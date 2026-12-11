'use strict';
/* Kerbeors Share — browser-to-browser file transfer.
 *
 * How it works
 *  - Two browsers connect with WebRTC (a direct, DTLS-encrypted data channel).
 *  - A free PeerJS helper server only introduces them (swaps connection details).
 *  - Every message is also encrypted with AES-256-GCM using a key that lives only in the
 *    link's #fragment. Browsers never send the fragment to any server.
 *  - Files are read and sent in 63 KB pieces with flow control, and written to disk as they
 *    arrive (File System Access API, or a service-worker download stream), so size is not
 *    limited by memory except on iPhone/iPad.
 */

// ---------- constants ----------
const CHUNK = 63 * 1024;            // fits under every browser's data-channel message limit
const WINDOW = 256;                 // max chunks in flight before the receiver acks (~16 MB)
const ACK_EVERY = 32;
const BUF_HIGH = 8 * 1024 * 1024;
const BUF_LOW = 1 * 1024 * 1024;
const READ_BLOCK = 16;              // chunks read from disk at a time (~1 MB)
const DEFAULT_CFG = {
  iceServers: [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' },
    {
      urls: [
        'turn:eu-0.turn.peerjs.com:3478',
        'turn:us-0.turn.peerjs.com:3478',
        'turn:eu-0.turn.peerjs.com:3478?transport=tcp',
      ],
      username: 'peerjs',
      credential: 'peerjsp',
    },
  ],
  // null = free public PeerJS server. Or self-host: { "host": "...", "port": 443, "path": "/", "secure": true }
  peerServer: null,
};

// ---------- small helpers ----------
const $ = (id) => document.getElementById(id);
const te = new TextEncoder();
const td = new TextDecoder();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const nChunks = (size) => Math.ceil(size / CHUNK);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function fmtBytes(n) {
  if (n < 1024) return n + ' B';
  const u = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return n.toFixed(n < 10 ? 1 : 0) + ' ' + u[i];
}
function fmtRate(bytes, ms) { return ms > 500 ? fmtBytes((bytes / ms) * 1000) + '/s' : ''; }
function b64uEnc(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64uDec(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const b = atob(s);
  const u8 = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) u8[i] = b.charCodeAt(i);
  return u8;
}
function randId(bytes = 12) { return b64uEnc(crypto.getRandomValues(new Uint8Array(bytes))).replace(/[-_]/g, 'x'); }

function loadCfg() {
  try {
    const c = JSON.parse(localStorage.getItem('kfs.cfg') || 'null');
    if (c && Array.isArray(c.iceServers)) return c;
  } catch (_) {}
  return DEFAULT_CFG;
}
const CFG = loadCfg();

function peerOptions() {
  const o = { config: { iceServers: CFG.iceServers }, debug: 1 };
  if (CFG.peerServer) Object.assign(o, CFG.peerServer);
  return o;
}

// ---------- device detection ----------
const UA = navigator.userAgent;
const isIOS = /iPad|iPhone|iPod/.test(UA) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const isAndroid = /Android/i.test(UA);
const isSafari = /^((?!chrome|android|crios|fxios|edg).)*safari/i.test(UA);
function deviceLabel() {
  const os = isIOS ? (/iPad/.test(UA) || navigator.maxTouchPoints > 1 && /Mac/.test(UA) ? 'iPad' : 'iPhone')
    : isAndroid ? 'Android' : /Windows/.test(UA) ? 'Windows' : /Mac/.test(UA) ? 'Mac' : /CrOS/.test(UA) ? 'ChromeOS' : /Linux/.test(UA) ? 'Linux' : 'Device';
  const br = /Edg\//.test(UA) ? 'Edge' : /OPR\//.test(UA) ? 'Opera' : /Firefox|FxiOS/.test(UA) ? 'Firefox'
    : /Chrome|CriOS/.test(UA) ? 'Chrome' : /Safari/.test(UA) ? 'Safari' : 'Browser';
  return os + ' · ' + br;
}

// ---------- service worker (streaming downloads) ----------
let swReady = false;
const swPromise = (async () => {
  if (!('serviceWorker' in navigator) || !window.isSecureContext) return false;
  try {
    await navigator.serviceWorker.register('./sw.js');
    if (!navigator.serviceWorker.controller) {
      await Promise.race([
        new Promise((r) => navigator.serviceWorker.addEventListener('controllerchange', r, { once: true })),
        sleep(4000),
      ]);
    }
    swReady = !!navigator.serviceWorker.controller;
  } catch (e) { console.warn('SW', e); }
  return swReady;
})();

function saveMethod() {
  if (!isIOS && !isAndroid && typeof window.showDirectoryPicker === 'function') return 'fs';
  if (swReady && !isIOS && !isSafari) return 'sw';
  return 'mem';
}
function memLimit() { return isIOS ? 1.5e9 : isAndroid ? 1.5e9 : 4e9; }
function saveMethodText(m, who = 'this device') {
  if (m === 'fs') return 'Saves straight to disk as it arrives, so there is no practical size limit.';
  if (m === 'sw') return 'Streams into the Downloads folder as it arrives, so very large files are fine.';
  return `Files are held in memory until saved. Keep each file under about ${fmtBytes(memLimit())} on ${who}, and keep the screen on.`;
}

// ---------- crypto ----------
// Frame: [1][iv 12][ciphertext]                        control message (JSON)
//        [2][file u32][chunk u32][iv 12][ciphertext]   file chunk; header is authenticated (AAD)
async function encCtrl(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = new Uint8Array([1]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, te.encode(JSON.stringify(obj))));
  const out = new Uint8Array(13 + ct.length);
  out[0] = 1; out.set(iv, 1); out.set(ct, 13);
  return out.buffer;
}
async function encChunk(key, f, c, data) {
  const head = new Uint8Array(9);
  const dv = new DataView(head.buffer);
  head[0] = 2; dv.setUint32(1, f); dv.setUint32(5, c);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: head }, key, data));
  const out = new Uint8Array(21 + ct.length);
  out.set(head, 0); out.set(iv, 9); out.set(ct, 21);
  return out.buffer;
}
async function decFrame(key, buf) {
  const u8 = new Uint8Array(buf);
  if (u8[0] === 1) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u8.subarray(1, 13), additionalData: u8.subarray(0, 1) }, key, u8.subarray(13));
    return { type: 'ctrl', msg: JSON.parse(td.decode(pt)) };
  }
  if (u8[0] === 2) {
    const dv = new DataView(buf);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u8.subarray(9, 21), additionalData: u8.subarray(0, 9) }, key, u8.subarray(21));
    return { type: 'chunk', f: dv.getUint32(1), c: dv.getUint32(5), data: pt };
  }
  throw new Error('unknown frame');
}
async function toArrayBuffer(d) {
  if (d instanceof ArrayBuffer) return d;
  if (ArrayBuffer.isView(d)) return d.buffer.slice(d.byteOffset, d.byteOffset + d.byteLength);
  if (typeof Blob !== 'undefined' && d instanceof Blob) return d.arrayBuffer();
  throw new Error('unexpected data');
}
// Short code that matches on both screens only if no one swapped the connection in the middle:
// it hashes both ends' DTLS certificate fingerprints together with the secret key.
async function securityCode(pc, keyRaw) {
  const fp = (s) => ((s || '').match(/a=fingerprint:\S+ (\S+)/) || [])[1] || '';
  const fps = [fp(pc.localDescription && pc.localDescription.sdp), fp(pc.remoteDescription && pc.remoteDescription.sdp)].sort().join('|');
  const a = te.encode(fps);
  const buf = new Uint8Array(a.length + keyRaw.length);
  buf.set(a); buf.set(keyRaw, a.length);
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
  const n = ((h[0] << 16) | (h[1] << 8) | h[2]) % 1000000;
  return String(n).padStart(6, '0').replace(/(\d{3})(\d{3})/, '$1 $2');
}
async function connType(pc) {
  try {
    const stats = await pc.getStats();
    let pairId = null, pair = null;
    stats.forEach((r) => { if (r.type === 'transport' && r.selectedCandidatePairId) pairId = r.selectedCandidatePairId; });
    stats.forEach((r) => {
      if (r.type !== 'candidate-pair') return;
      if (pairId ? r.id === pairId : (r.selected || (r.nominated && r.state === 'succeeded'))) pair = r;
    });
    if (!pair) return 'unknown';
    const l = stats.get(pair.localCandidateId), rm = stats.get(pair.remoteCandidateId);
    if ((l && l.candidateType === 'relay') || (rm && rm.candidateType === 'relay')) return 'relay';
    if (l && l.candidateType === 'host' && rm && rm.candidateType === 'host') return 'lan';
    return 'direct';
  } catch (_) { return 'unknown'; }
}
const CONN_TEXT = {
  direct: ['Direct peer-to-peer', 'ok'],
  lan: ['Direct, same network', 'ok'],
  relay: ['Through relay (still encrypted)', 'warn'],
  unknown: ['Connected', 'ok'],
};

// ---------- keep screen awake ----------
let wakeLock = null, wantAwake = false;
async function keepAwake(on) {
  wantAwake = on;
  try {
    if (on && 'wakeLock' in navigator && !wakeLock) {
      wakeLock = await navigator.wakeLock.request('screen');
      wakeLock.addEventListener('release', () => { wakeLock = null; });
    } else if (!on && wakeLock) { await wakeLock.release(); wakeLock = null; }
  } catch (_) {}
}
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && wantAwake) keepAwake(true);
});

// =====================================================================
// Readiness: "Can I share from here?"
// =====================================================================
const CHECKS = new Map(); // id -> {status, label, detail, required}
const ORDER = ['browser', 'secure', 'signal', 'direct', 'relay', 'storage', 'files', 'link'];
let LINK = null; // {status:'pending'|'ok'|'fail', kind, reason}

let SIGNAL = null; // remembered across re-checks
function setCheck(id, status, label, detail, required = true) {
  if (id === 'signal' && status !== 'pending') SIGNAL = { status, detail };
  CHECKS.set(id, { status, label, detail, required });
  renderStatus();
}

function computeVerdict() {
  const get = (id) => CHECKS.get(id);
  const fails = [...CHECKS.values()].filter((c) => c.status === 'fail' && c.required);
  if (fails.length) return { s: 'no', title: 'No, sharing won\'t work here', sub: fails[0].detail };
  if (LINK && LINK.status === 'fail') return { s: 'no', title: 'No, couldn\'t connect', sub: LINK.reason };

  const files = get('files');
  if (LINK && LINK.status === 'ok') {
    const [txt] = CONN_TEXT[LINK.kind] || CONN_TEXT.unknown;
    if (files && files.status === 'warn') return { s: 'partial', title: 'Partly, some files are too big', sub: files.detail };
    return { s: 'yes', title: 'Yes, connected', sub: `${txt}. ${ROLE === 'recv' ? 'You can download now.' : 'The receiver can download now.'}` };
  }

  const pending = ORDER.some((id) => get(id) && get(id).status === 'pending');
  const d = get('direct'), r = get('relay');
  if (pending && !(d && d.status === 'ok')) {
    if (LINK && LINK.status === 'pending') return { s: 'checking', title: 'Connecting…', sub: LINK.reason || 'Reaching the other device.' };
    return { s: 'checking', title: 'Checking…', sub: 'Testing your browser and network.' };
  }
  const direct = d && d.status === 'ok', relay = r && r.status === 'ok';
  if (!direct && !relay) {
    return { s: 'partial', title: 'Only on the same network', sub: 'This network blocks internet peer-to-peer and relays. Sharing works only with devices on the same Wi-Fi or LAN, unless you add a TURN relay on port 443 (Advanced).' };
  }
  if (files && files.status === 'warn') return { s: 'partial', title: 'Partly, some files are too big', sub: files.detail };
  if (LINK && LINK.status === 'pending') return { s: direct || relay ? 'yes' : 'checking', title: 'Yes, connecting now…', sub: LINK.reason || 'Your network is fine. Reaching the other device.' };
  return direct
    ? { s: 'yes', title: 'Yes, sharing will work', sub: 'This browser and network support direct, encrypted peer-to-peer transfer.' + (relay ? ' A relay is ready as a backup.' : '') }
    : { s: 'yes', title: 'Yes, through a relay', sub: 'Direct connections are blocked here, so data goes through a relay. It stays end-to-end encrypted but may be slower.' };
}

function renderStatus() {
  const v = computeVerdict();
  const box = $('status');
  box.className = 'card status s-' + v.s;
  $('vBadge').textContent = { yes: 'YES', no: 'NO', partial: 'PARTLY', checking: '…' }[v.s];
  $('vTitle').textContent = v.title;
  $('vSub').textContent = v.sub;
  const icon = { ok: '✓', warn: '!', fail: '✕', pending: '…' };
  const items = ORDER.filter((id) => CHECKS.has(id)).map((id) => {
    const c = CHECKS.get(id);
    return `<li class="${c.status}"><span class="ic">${icon[c.status]}</span><div><div class="lbl">${esc(c.label)}</div><div class="det">${esc(c.detail)}</div></div></li>`;
  });
  $('checks').innerHTML = items.join('');
}

function probeNetwork() {
  return new Promise(async (resolve) => {
    const found = { host: false, srflx: false, relay: false, relayProtos: new Set() };
    let pc;
    try {
      pc = new RTCPeerConnection({ iceServers: CFG.iceServers });
    } catch (e) { resolve(found); return; }
    pc.createDataChannel('probe');
    const finish = () => { try { pc.close(); } catch (_) {} resolve(found); };
    const timer = setTimeout(finish, 10000);
    pc.onicecandidate = (e) => {
      if (!e.candidate) { clearTimeout(timer); finish(); return; }
      const c = e.candidate;
      const type = c.type || ((c.candidate || '').match(/ typ (\w+)/) || [])[1];
      if (type === 'host' || type === 'srflx' || type === 'relay') found[type] = true;
      if (type === 'relay') found.relayProtos.add(c.relayProtocol || (c.url || '').split(':')[0] || 'udp');
      if (type === 'srflx') setCheck('direct', 'ok', 'Direct peer-to-peer over the internet', 'Possible. Your network lets this browser make direct connections.', false);
      if (type === 'relay') setCheck('relay', 'ok', 'Relay fallback (TURN)', 'Reachable. If the other side\'s network is strict, data can go through the relay, still encrypted.', false);
    };
    try { await pc.setLocalDescription(await pc.createOffer()); } catch (_) { clearTimeout(timer); finish(); }
  });
}

async function runChecks() {
  CHECKS.clear();
  const hasRTC = typeof RTCPeerConnection === 'function';
  const hasCrypto = !!(window.crypto && crypto.subtle);
  setCheck('browser', hasRTC ? 'ok' : 'fail', 'Browser supports peer-to-peer (WebRTC)',
    hasRTC ? deviceLabel() + ' supports it.' : 'This browser has WebRTC turned off or unsupported. Use a current Chrome, Edge, Firefox or Safari. On a work laptop, IT may have disabled it.');
  setCheck('secure', window.isSecureContext && hasCrypto ? 'ok' : 'fail', 'Secure page (HTTPS) and encryption',
    window.isSecureContext && hasCrypto ? 'Encryption is available.' : 'Open this page over https:// (or localhost). Encryption is unavailable on plain http.');
  if (!hasRTC) { renderStatus(); return; }

  setCheck('direct', 'pending', 'Direct peer-to-peer over the internet', 'Testing…', false);
  setCheck('relay', 'pending', 'Relay fallback (TURN)', 'Testing…', false);
  if (SIGNAL) setCheck('signal', SIGNAL.status, 'Connection helper reachable', SIGNAL.detail);
  else setCheck('signal', 'pending', 'Connection helper reachable', 'Connecting…');

  await swPromise;
  const m = saveMethod();
  setCheck('storage', m === 'mem' ? 'warn' : 'ok', 'Receiving large files on this device', saveMethodText(m), false);
  if (ROLE === 'recv' && R.files.length) evaluateFileFit();

  const found = await probeNetwork();
  if (!found.srflx) {
    setCheck('direct', found.host ? 'warn' : 'fail', 'Direct peer-to-peer over the internet',
      found.host ? 'Blocked by this network (common on corporate/guest Wi-Fi). Direct connections work only on the same local network.' : 'No network path found. WebRTC may be blocked by policy or a firewall.', false);
  }
  if (!found.relay) {
    setCheck('relay', 'warn', 'Relay fallback (TURN)',
      'Not reachable from this network. If the other network is also strict, the connection will fail. A TURN server on port 443 (Advanced) usually gets through corporate firewalls.', false);
  } else {
    setCheck('relay', 'ok', 'Relay fallback (TURN)', 'Reachable via ' + [...found.relayProtos].join(', ').toUpperCase() + '. Used only if a direct connection fails. Data stays encrypted.', false);
  }
}
$('recheck').addEventListener('click', () => runChecks());

// =====================================================================
// Peer setup (shared)
// =====================================================================
const hash = location.hash.slice(1);
const ROLE = /^[A-Za-z0-9]+\.[A-Za-z0-9_-]{43}$/.test(hash) ? 'recv' : 'send';
let PEER = null;

function makePeer(id, onOpen) {
  if (typeof Peer !== 'function') {
    setCheck('signal', 'fail', 'Connection helper reachable', 'The app did not load completely. Reload the page.');
    return null;
  }
  const p = new Peer(id, peerOptions());
  const t = setTimeout(() => {
    if (!p.open) setCheck('signal', 'fail', 'Connection helper reachable', 'Can\'t reach the connection helper (0.peerjs.com). A firewall or web filter may block it. Try another network, or self-host a PeerJS server (Advanced).');
  }, 12000);
  p.on('open', (pid) => {
    clearTimeout(t);
    setCheck('signal', 'ok', 'Connection helper reachable', 'Connected. It only introduces the two devices and never sees your files.');
    onOpen && onOpen(pid);
  });
  p.on('disconnected', () => { if (!p.destroyed) setTimeout(() => { try { p.reconnect(); } catch (_) {} }, 1500); });
  return p;
}

// =====================================================================
// SENDER
// =====================================================================
const S = { files: [], key: null, keyRaw: null, link: '', receivers: new Map(), nextNo: 1 };

async function initSender() {
  $('send').hidden = false;
  $('vQuestion').textContent = 'Can I share from here?';
  S.key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  S.keyRaw = new Uint8Array(await crypto.subtle.exportKey('raw', S.key));
  const tryOpen = () => {
    const id = 'kfs' + randId(12);
    PEER = makePeer(id, (pid) => {
      S.link = location.origin + location.pathname + '#' + pid + '.' + b64uEnc(S.keyRaw);
      renderShare();
    });
    if (!PEER) return;
    PEER.on('error', (err) => {
      console.warn('peer error', err.type, err);
      if (err.type === 'unavailable-id') { PEER.destroy(); tryOpen(); }
      else if (err.type === 'network' || err.type === 'server-error' || err.type === 'socket-error') {
        if (!PEER.open) setCheck('signal', 'fail', 'Connection helper reachable', 'Can\'t reach the connection helper. A firewall or web filter may block it.');
      } else if (err.type === 'browser-incompatible') {
        setCheck('browser', 'fail', 'Browser supports peer-to-peer (WebRTC)', 'This browser cannot make peer-to-peer connections.');
      }
    });
    PEER.on('connection', onIncoming);
  };
  tryOpen();

  const input = $('fileInput'), drop = $('drop');
  input.addEventListener('change', () => { addFiles(input.files); input.value = ''; });
  ['dragenter', 'dragover'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', (e) => addFiles(e.dataTransfer.files));
  document.addEventListener('dragover', (e) => e.preventDefault());
  document.addEventListener('drop', (e) => { e.preventDefault(); if (e.dataTransfer && e.dataTransfer.files.length) addFiles(e.dataTransfer.files); });

  $('copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(S.link); } catch (_) { $('link').select(); document.execCommand('copy'); }
    $('copy').textContent = 'Copied ✓';
    setTimeout(() => ($('copy').textContent = 'Copy'), 1600);
  });
  if (navigator.share) {
    $('nativeShare').hidden = false;
    $('nativeShare').addEventListener('click', () => navigator.share({ title: 'Files for you', url: S.link }).catch(() => {}));
  }
  window.addEventListener('beforeunload', (e) => {
    if (S.files.length && S.link) { e.preventDefault(); e.returnValue = ''; }
  });
}

function addFiles(list) {
  const arr = [...(list || [])].filter((f) => f && f.size >= 0);
  if (!arr.length) return;
  S.files.push(...arr);
  renderSendFiles();
  renderShare();
  for (const st of S.receivers.values()) if (st.verified) sendManifest(st);
}

function manifest() {
  return { t: 'manifest', chunk: CHUNK, files: S.files.map((f) => ({ name: f.name, size: f.size, type: f.type || 'application/octet-stream' })) };
}

function renderSendFiles() {
  $('sendList').hidden = !S.files.length;
  const locked = [...S.receivers.values()].some((r) => r.verified);
  $('sendFiles').innerHTML = S.files.map((f, i) => `
    <li class="file"><div class="top-row"><span class="name">${esc(f.name)}</span><span class="size">${fmtBytes(f.size)}</span>
    ${locked ? '' : `<button class="x" data-rm="${i}" aria-label="Remove ${esc(f.name)}">×</button>`}</div></li>`).join('');
  $('sendTotal').textContent = S.files.length + (S.files.length === 1 ? ' file · ' : ' files · ') + fmtBytes(S.files.reduce((a, f) => a + f.size, 0));
  $('sendFiles').querySelectorAll('[data-rm]').forEach((b) => b.addEventListener('click', () => {
    S.files.splice(+b.dataset.rm, 1);
    renderSendFiles(); renderShare();
  }));
}

function renderShare() {
  const show = S.files.length > 0 && !!S.link;
  $('shareBox').hidden = !show;
  if (!show) return;
  if ($('link').value !== S.link) {
    $('link').value = S.link;
    try {
      const qr = qrcode(0, 'M');
      qr.addData(S.link);
      qr.make();
      $('qr').innerHTML = qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
    } catch (e) { $('qr').hidden = true; }
  }
  $('waiting').hidden = S.receivers.size > 0;
}

function onIncoming(conn) {
  const st = {
    conn, no: S.nextNo++, verified: false, caps: null, f: -1, ackC: 0, token: null, wake: null,
    sentBytes: 0, done: new Set(), kind: null, sas: '', status: 'Connecting…', t0: 0, rateBytes: 0, lastFile: -1,
  };
  S.receivers.set(conn, st);
  let chain = Promise.resolve();
  conn.on('open', () => {
    const dc = conn.dataChannel;
    dc.bufferedAmountLowThreshold = BUF_LOW;
    dc.addEventListener('bufferedamountlow', () => notify(st));
    st.status = 'Checking the key…';
    renderReceivers();
  });
  conn.on('data', (d) => { chain = chain.then(() => senderHandle(st, d)).catch((e) => console.error(e)); });
  conn.on('close', () => {
    if (st.token) st.token.cancel = true;
    notify(st);
    st.status = st.done.size === S.files.length && S.files.length ? 'Finished and disconnected' : 'Disconnected (they may reconnect and resume)';
    st.closed = true;
    renderReceivers();
    updateSenderLink();
  });
  conn.on('error', (e) => console.warn('conn error', e));
  renderShare();
  renderReceivers();
}

function notify(st) { const w = st.wake; st.wake = null; if (w) w(); }
function waitWake(st) { return new Promise((r) => { st.wake = r; setTimeout(r, 400); }); }

async function sendCtrlTo(st, obj) {
  const dc = st.conn.dataChannel;
  if (!dc || dc.readyState !== 'open') return;
  dc.send(await encCtrl(S.key, obj));
}
function sendManifest(st) { return sendCtrlTo(st, manifest()); }

async function senderHandle(st, raw) {
  let fr;
  try { fr = await decFrame(S.key, await toArrayBuffer(raw)); }
  catch (e) {
    if (!st.verified) { st.status = 'Rejected: wrong key'; renderReceivers(); st.conn.close(); }
    return;
  }
  if (fr.type !== 'ctrl') return;
  const m = fr.msg;
  if (m.t === 'hello') {
    st.verified = true;
    st.caps = m.caps || {};
    st.status = 'Connected, waiting for them to pick files';
    await sendManifest(st);
    renderSendFiles();
    const pc = st.conn.peerConnection;
    st.sas = await securityCode(pc, S.keyRaw);
    renderReceivers();
    setTimeout(async () => { st.kind = await connType(pc); renderReceivers(); updateSenderLink(); }, 800);
    keepAwake(true);
  } else if (!st.verified) {
    return;
  } else if (m.t === 'get') {
    pump(st, m.f | 0, Math.max(0, m.from | 0));
  } else if (m.t === 'ack') {
    if (m.f === st.f) { st.ackC = m.c; notify(st); renderReceiverProgress(st); }
  } else if (m.t === 'done') {
    st.done.add(m.f);
    if (st.f === m.f) st.ackC = nChunks(S.files[m.f].size);
    st.status = st.done.size >= S.files.length ? 'All files delivered ✓' : `Delivered ${st.done.size} of ${S.files.length}`;
    renderReceivers();
  }
}

async function pump(st, f, from) {
  if (st.token) st.token.cancel = true;
  notify(st);
  const tok = (st.token = { cancel: false });
  const file = S.files[f];
  if (!file) { await sendCtrlTo(st, { t: 'err', f, msg: 'File no longer available' }); return; }
  const total = nChunks(file.size);
  const dc = st.conn.dataChannel;
  st.f = f; st.ackC = from; st.t0 = performance.now(); st.rateStart = from;
  st.status = `Sending ${f + 1} of ${S.files.length}: ${file.name}`;
  renderReceivers();
  let c = from;
  try {
    while (c < total) {
      const blockStart = c;
      const blockEnd = Math.min(total, c + READ_BLOCK);
      const buf = await file.slice(blockStart * CHUNK, Math.min(file.size, blockEnd * CHUNK)).arrayBuffer();
      for (; c < blockEnd; c++) {
        while (!tok.cancel && dc.readyState === 'open' && (c - st.ackC >= WINDOW || dc.bufferedAmount > BUF_HIGH)) await waitWake(st);
        if (tok.cancel || dc.readyState !== 'open') return;
        const off = (c - blockStart) * CHUNK;
        dc.send(await encChunk(S.key, f, c, buf.slice(off, off + CHUNK)));
      }
    }
    if (!tok.cancel && dc.readyState === 'open') dc.send(await encCtrl(S.key, { t: 'eof', f }));
  } catch (e) {
    console.error(e);
    await sendCtrlTo(st, { t: 'err', f, msg: 'Sender could not read this file. It may have been moved or deleted.' });
  }
}

function updateSenderLink() {
  const live = [...S.receivers.values()].filter((r) => r.verified && !r.closed);
  if (!live.length) { LINK = null; renderStatus(); return; }
  const kinds = live.map((r) => r.kind).filter(Boolean);
  LINK = { status: 'ok', kind: kinds.includes('relay') ? 'relay' : kinds[0] || 'unknown' };
  // warn if a receiver can't hold the biggest file
  const tooBig = live.find((r) => r.caps && r.caps.save === 'mem' && S.files.some((f) => f.size > r.caps.memLimit));
  if (tooBig) setCheck('files', 'warn', 'Receiver can handle these file sizes', `${tooBig.caps.device || 'The receiver'} keeps files in memory and may fail on files over ${fmtBytes(tooBig.caps.memLimit)}. A computer is safer for very large files.`, false);
  else if (CHECKS.has('files')) CHECKS.delete('files');
  renderStatus();
}

function renderReceivers() {
  const html = [...S.receivers.values()].map((st) => {
    const [ct, cls] = st.kind ? CONN_TEXT[st.kind] : ['', ''];
    const caps = st.caps || {};
    const memWarn = caps.save === 'mem' && S.files.some((f) => f.size > caps.memLimit);
    return `<div class="card" id="rcv${st.no}">
      <div class="rcv-head"><span class="who">Receiver ${st.no}</span>
        ${caps.device ? `<span class="pill info">${esc(caps.device)}</span>` : ''}
        ${ct ? `<span class="pill ${cls}">${esc(ct)}</span>` : ''}
        ${memWarn ? `<span class="pill warn">May not handle files over ${fmtBytes(caps.memLimit)}</span>` : ''}
      </div>
      ${st.sas ? `<div class="sas">Security code <span class="sascode">${st.sas}</span><span class="muted">Should match their screen.</span></div>` : ''}
      <div class="muted" data-status>${esc(st.status)}</div>
      <div class="bar" style="margin-top:8px"><i data-bar></i></div>
      <div class="muted" data-rate style="margin-top:4px"></div>
    </div>`;
  }).join('');
  $('receivers').innerHTML = html;
  for (const st of S.receivers.values()) renderReceiverProgress(st);
  renderShare();
  updateSenderLink();
}

function renderReceiverProgress(st) {
  const el = $('rcv' + st.no);
  if (!el || st.f < 0 || !S.files[st.f]) return;
  const file = S.files[st.f];
  const total = nChunks(file.size) || 1;
  const pct = Math.min(100, (st.ackC / total) * 100);
  el.querySelector('[data-bar]').style.width = pct.toFixed(1) + '%';
  el.querySelector('.bar').classList.toggle('done', st.done.has(st.f));
  const sent = Math.min(file.size, st.ackC * CHUNK);
  const rate = fmtRate((st.ackC - st.rateStart) * CHUNK, performance.now() - st.t0);
  el.querySelector('[data-rate]').textContent = `${file.name}: ${fmtBytes(sent)} of ${fmtBytes(file.size)} (${pct.toFixed(0)}%)${rate ? ' · ' + rate : ''}`;
}

// =====================================================================
// RECEIVER
// =====================================================================
const R = {
  senderId: '', key: null, keyRaw: null, conn: null, files: [], state: [], // state[i] = {status, written, bytes, blob, ...}
  queue: [], running: false, active: null, attempts: 0, everConnected: false, wantConn: true,
};

async function initReceiver() {
  $('recv').hidden = false;
  $('vQuestion').textContent = 'Can I receive these files?';
  const [sid, k] = hash.split('.');
  R.senderId = sid;
  try {
    R.keyRaw = b64uDec(k);
    R.key = await crypto.subtle.importKey('raw', R.keyRaw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  } catch (e) {
    LINK = { status: 'fail', reason: 'This link is damaged. Ask the sender to copy it again.' };
    renderStatus(); return;
  }
  LINK = { status: 'pending', reason: 'Reaching the sender…' };
  PEER = makePeer(undefined, () => connectToSender());
  if (!PEER) return;
  PEER.on('error', (err) => {
    console.warn('peer error', err.type, err);
    if (err.type === 'peer-unavailable') {
      if (R.everConnected) { scheduleReconnect(); return; }
      LINK = { status: 'fail', reason: 'The sender\'s page is closed or offline. Ask them to open it again and keep it open.' };
      $('recvTitle').textContent = 'Sender is offline';
      renderStatus();
    } else if (err.type === 'network' || err.type === 'server-error' || err.type === 'socket-error') {
      if (!PEER.open) setCheck('signal', 'fail', 'Connection helper reachable', 'Can\'t reach the connection helper. A firewall or web filter may block it.');
    }
  });

  $('dlAll').addEventListener('click', () => downloadAll());
  window.addEventListener('beforeunload', (e) => {
    if (R.running) { e.preventDefault(); e.returnValue = ''; }
  });
}

function connectToSender() {
  if (!PEER || PEER.destroyed) return;
  if (R.conn) { try { R.conn.close(); } catch (_) {} }
  const conn = PEER.connect(R.senderId, { reliable: true, serialization: 'raw' });
  R.conn = conn;
  let chain = Promise.resolve();
  const timer = setTimeout(() => {
    if (conn.open || R.conn !== conn) return;
    if (R.everConnected) { scheduleReconnect(); return; }
    LINK = { status: 'fail', reason: 'Both networks block peer-to-peer connections and no relay got through. Try a different network (e.g. phone hotspot), or add a TURN relay on port 443 in Advanced on both devices.' };
    $('recvTitle').textContent = 'Could not connect';
    renderStatus();
  }, 30000);

  conn.on('open', async () => {
    clearTimeout(timer);
    R.everConnected = true; R.attempts = 0;
    const dc = conn.dataChannel;
    await swPromise;
    const save = saveMethod();
    dc.send(await encCtrl(R.key, { t: 'hello', caps: { device: deviceLabel(), save, memLimit: memLimit() } }));
    const sas = await securityCode(conn.peerConnection, R.keyRaw);
    $('sas').textContent = sas; $('sasBox').hidden = false;
    setTimeout(async () => {
      const kind = await connType(conn.peerConnection);
      if (R.conn !== conn || !conn.open || (LINK && LINK.status === 'fail')) return;
      LINK = { status: 'ok', kind };
      const [txt, cls] = CONN_TEXT[kind];
      $('connBadge').textContent = txt; $('connBadge').className = 'pill ' + cls; $('connBadge').hidden = false;
      renderStatus();
    }, 800);
    LINK = { status: 'ok', kind: 'unknown' };
    renderStatus();
  });
  conn.on('data', (d) => { chain = chain.then(() => receiverHandle(conn, d)).catch((e) => console.error(e)); });
  conn.on('close', () => {
    if (R.conn !== conn) return;
    const allDone = R.files.length && R.state.every((s) => s.status === 'done');
    if (allDone) { $('connBadge').textContent = 'Finished'; return; }
    if (!R.files.length) { // sender hung up before sending the file list: the key was rejected
      LINK = { status: 'fail', reason: 'The sender rejected this link (the key does not match). Ask them to copy the link again.' };
      $('recvTitle').textContent = 'Link not accepted';
      $('sasBox').hidden = true; $('connBadge').hidden = true;
      renderStatus(); return;
    }
    LINK = { status: 'pending', reason: 'Connection dropped. Reconnecting to resume…' };
    $('connBadge').textContent = 'Reconnecting…'; $('connBadge').className = 'pill warn';
    renderStatus();
    scheduleReconnect();
  });
  conn.on('error', (e) => console.warn('conn error', e));
}

function scheduleReconnect() {
  if (R.reconnTimer) return;
  R.attempts++;
  if (R.attempts > 40) {
    LINK = { status: 'fail', reason: 'Lost the sender. Their page may be closed. Ask them to reopen it, then reload this page to resume.' };
    renderStatus(); return;
  }
  R.reconnTimer = setTimeout(() => {
    R.reconnTimer = null;
    if (PEER.disconnected) { try { PEER.reconnect(); } catch (_) {} }
    connectToSender();
  }, 3000);
}

async function sendCtrl(obj) {
  const c = R.conn;
  if (!c || !c.open || !c.dataChannel || c.dataChannel.readyState !== 'open') return;
  c.dataChannel.send(await encCtrl(R.key, obj));
}

async function receiverHandle(conn, raw) {
  if (conn !== R.conn) return;
  let fr;
  try { fr = await decFrame(R.key, await toArrayBuffer(raw)); }
  catch (e) {
    LINK = { status: 'fail', reason: 'Received data could not be decrypted. The link is wrong or the data was tampered with.' };
    renderStatus(); conn.close(); return;
  }
  if (fr.type === 'ctrl') return onRecvCtrl(fr.msg);
  const a = R.active;
  if (!a || fr.f !== a.f || fr.c !== a.written) return; // duplicate or stale
  await a.sink.write(new Uint8Array(fr.data));
  a.written++;
  a.bytes += fr.data.byteLength;
  if (a.written % ACK_EVERY === 0) sendCtrl({ t: 'ack', f: a.f, c: a.written });
  const now = performance.now();
  if (now - (a.lastUi || 0) > 200) { a.lastUi = now; renderRecvProgress(a.f); }
}

async function onRecvCtrl(m) {
  if (m.t === 'manifest') {
    R.attempts = 0;
    const first = !R.files.length;
    R.files = m.files;
    while (R.state.length < R.files.length) R.state.push({ status: 'ready', bytes: 0 });
    $('recvTitle').textContent = R.files.length === 1 ? '1 file ready' : `${R.files.length} files ready`;
    $('recvActions').hidden = false;
    $('saveNote').textContent = saveMethodText(saveMethod());
    renderRecvFiles();
    evaluateFileFit();
    if (R.active) sendCtrl({ t: 'get', f: R.active.f, from: R.active.written }); // resume after reconnect
    else if (!first && R.queue.length && !R.running) runQueue();
  } else if (m.t === 'eof') {
    const a = R.active;
    if (!a || a.f !== m.f) return;
    const total = nChunks(R.files[a.f].size);
    if (a.written !== total) { sendCtrl({ t: 'get', f: a.f, from: a.written }); return; }
    sendCtrl({ t: 'ack', f: a.f, c: a.written });
    a.finish();
  } else if (m.t === 'err') {
    const a = R.active;
    if (a && a.f === m.f) a.fail(m.msg || 'Sender error');
  }
}

function evaluateFileFit() {
  if (!R.files.length) return;
  const m = saveMethod();
  const tooBig = m === 'mem' ? R.files.filter((f) => f.size > memLimit()) : [];
  if (tooBig.length) {
    setCheck('files', 'warn', 'These files fit on this device',
      `${tooBig.length} of ${R.files.length} file(s) are larger than this device can safely hold (~${fmtBytes(memLimit())}). Try a computer for those.`, false);
  } else {
    setCheck('files', 'ok', 'These files fit on this device', `${fmtBytes(R.files.reduce((a, f) => a + f.size, 0))} total. ${m === 'mem' ? 'Within this device\'s memory limit.' : 'No size limit with this browser.'}`, false);
  }
  renderRecvFiles();
}

function fileFit(f) {
  return saveMethod() !== 'mem' || f.size <= memLimit();
}

function renderRecvFiles() {
  $('recvFiles').innerHTML = R.files.map((f, i) => {
    const s = R.state[i] || {};
    const fit = fileFit(f);
    let pill = fit ? '<span class="pill ok">Can receive</span>' : `<span class="pill bad">Too big for this device</span>`;
    let btn = '';
    if (s.status === 'ready' || s.status === 'error') btn = `<button class="btn small ${fit ? '' : 'ghost'}" data-dl="${i}">${s.status === 'error' ? 'Retry' : 'Download'}</button>`;
    else if (s.status === 'queued') pill = '<span class="pill info">Queued</span>';
    else if (s.status === 'active') pill = '<span class="pill info">Receiving…</span>';
    else if (s.status === 'done') {
      pill = '<span class="pill ok">Done ✓</span>';
      if (s.blobUrl) btn = `<button class="btn small" data-save="${i}">Save</button>` + (s.canShare ? ` <button class="btn small ghost" data-share="${i}">Share / Save to Files</button>` : '');
    }
    return `<li class="file" id="rf${i}">
      <div class="top-row"><span class="name">${esc(f.name)}</span><span class="size">${fmtBytes(f.size)}</span></div>
      <div class="meta">${pill}${btn}<span data-msg>${esc(s.msg || '')}</span></div>
      ${s.status === 'active' || s.status === 'done' ? `<div class="bar ${s.status === 'done' ? 'done' : ''}"><i style="width:${s.status === 'done' ? 100 : 0}%"></i></div><div class="muted" data-rate></div>` : ''}
    </li>`;
  }).join('');
  $('recvFiles').querySelectorAll('[data-dl]').forEach((b) => b.addEventListener('click', () => downloadOne(+b.dataset.dl)));
  $('recvFiles').querySelectorAll('[data-save]').forEach((b) => b.addEventListener('click', () => saveBlob(+b.dataset.save)));
  $('recvFiles').querySelectorAll('[data-share]').forEach((b) => b.addEventListener('click', () => shareBlob(+b.dataset.share)));
  const anyLeft = R.state.some((s) => s.status === 'ready' || s.status === 'error');
  $('dlAll').disabled = !anyLeft;
  if (R.active) renderRecvProgress(R.active.f);
}

function renderRecvProgress(i) {
  const el = $('rf' + i), a = R.active;
  if (!el || !a || a.f !== i) return;
  const f = R.files[i];
  const pct = f.size ? (a.bytes / f.size) * 100 : 100;
  const bar = el.querySelector('.bar > i');
  if (bar) bar.style.width = pct.toFixed(1) + '%';
  const rate = fmtRate(a.bytes - a.rateBase, performance.now() - a.t0);
  const r = el.querySelector('[data-rate]');
  if (r) r.textContent = `${fmtBytes(a.bytes)} of ${fmtBytes(f.size)} (${pct.toFixed(0)}%)${rate ? ' · ' + rate : ''}`;
}

const safeName = (n) => n.replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').slice(0, 200) || 'file';

async function downloadAll() {
  const todo = R.state.map((s, i) => i).filter((i) => R.state[i].status === 'ready' || R.state[i].status === 'error');
  if (!todo.length) return;
  let dir = null;
  if (saveMethod() === 'fs') {
    if (todo.length === 1) return downloadOne(todo[0]);
    try { dir = await window.showDirectoryPicker({ mode: 'readwrite', id: 'kfs' }); }
    catch (e) { return; } // user cancelled
  }
  for (const i of todo) enqueue({ f: i, dir });
}

async function downloadOne(i) {
  let handle = null;
  if (saveMethod() === 'fs') {
    try { handle = await window.showSaveFilePicker({ suggestedName: safeName(R.files[i].name), id: 'kfs' }); }
    catch (e) { return; }
  }
  enqueue({ f: i, handle });
}

function enqueue(job) {
  R.state[job.f].status = 'queued';
  R.state[job.f].msg = '';
  R.queue.push(job);
  renderRecvFiles();
  if (!R.running) runQueue();
}

async function runQueue() {
  R.running = true;
  keepAwake(true);
  while (R.queue.length) {
    const job = R.queue.shift();
    try { await receiveFile(job); }
    catch (e) {
      console.error(e);
      R.state[job.f].status = 'error';
      R.state[job.f].msg = e.message || String(e);
      renderRecvFiles();
    }
  }
  R.running = false;
  keepAwake(false);
  if (R.state.length && R.state.every((s) => s.status === 'done')) $('recvTitle').textContent = 'All files received ✓';
}

async function receiveFile({ f, dir, handle }) {
  const meta = R.files[f];
  const sink = await makeSink(meta, { dir, handle });
  const st = R.state[f];
  st.status = 'active'; st.msg = '';
  let finish, fail;
  const done = new Promise((res, rej) => { finish = res; fail = (m) => rej(new Error(m)); });
  R.active = { f, written: 0, bytes: 0, sink, t0: performance.now(), rateBase: 0, finish, fail };
  renderRecvFiles();
  sendCtrl({ t: 'get', f, from: 0 });
  try {
    await done;
    await sink.close();
    const extra = sink.result ? sink.result() : {};
    Object.assign(st, { status: 'done', msg: sink.doneMsg || '' }, extra);
    sendCtrl({ t: 'done', f });
  } catch (e) {
    sink.abort();
    throw e;
  } finally {
    R.active = null;
    renderRecvFiles();
  }
  if (st.blobUrl && !isIOS) saveBlob(f); // desktop Safari etc.: start the save right away
}

// ---------- sinks: where received bytes go ----------
async function makeSink(meta, { dir, handle }) {
  const method = saveMethod();
  if (method === 'fs') {
    const h = handle || await dir.getFileHandle(safeName(meta.name), { create: true });
    const w = await h.createWritable();
    return {
      write: (u8) => w.write(u8),
      close: () => w.close(),
      abort: () => { try { w.abort(); } catch (_) {} },
      doneMsg: 'Saved to disk',
    };
  }
  if (method === 'sw') return swSink(meta);
  return memSink(meta);
}

function swSink(meta) {
  return new Promise((resolve, reject) => {
    const ch = new MessageChannel();
    const id = randId(16);
    let seq = 0, pending = null, cancelled = false;
    ch.port1.onmessage = (e) => {
      const m = e.data;
      if (m.t === 'ready') {
        const iframe = document.createElement('iframe');
        iframe.hidden = true;
        iframe.src = new URL('./__dl/' + id, location.href).href;
        document.body.appendChild(iframe);
        setTimeout(() => iframe.remove(), 10 * 60 * 1000);
        resolve({
          write(u8) {
            if (cancelled) return Promise.reject(new Error('Download was cancelled in the browser'));
            const s = ++seq;
            return new Promise((res) => { pending = { s, res }; ch.port1.postMessage({ t: 'chunk', seq: s, data: u8 }, [u8.buffer]); });
          },
          close() { ch.port1.postMessage({ t: 'end' }); return Promise.resolve(); },
          abort() { ch.port1.postMessage({ t: 'abort' }); },
          doneMsg: 'Saved to Downloads',
        });
      } else if (m.t === 'ok') {
        if (pending && pending.s === m.seq) { const p = pending; pending = null; p.res(); }
      } else if (m.t === 'cancel') {
        cancelled = true;
        if (pending) { const p = pending; pending = null; p.res(); }
        if (R.active) R.active.fail('Download was cancelled in the browser');
      }
    };
    navigator.serviceWorker.controller.postMessage({ t: 'dl', id, name: safeName(meta.name), size: meta.size }, [ch.port2]);
    setTimeout(() => reject(new Error('Download helper did not respond. Reload and try again.')), 5000);
  });
}

function memSink(meta) {
  const parts = [];
  let cur = [], curBytes = 0;
  let blob = null;
  const flush = () => { if (cur.length) { parts.push(new Blob(cur)); cur = []; curBytes = 0; } };
  return {
    write(u8) { cur.push(u8); curBytes += u8.byteLength; if (curBytes >= 16 * 1024 * 1024) flush(); return Promise.resolve(); },
    close() { flush(); blob = new Blob(parts, { type: meta.type || 'application/octet-stream' }); return Promise.resolve(); },
    abort() { parts.length = 0; cur = []; },
    result() {
      const file = typeof File === 'function' ? new File([blob], safeName(meta.name), { type: blob.type }) : blob;
      const canShare = !!(navigator.canShare && navigator.canShare({ files: [file] }));
      return { blobUrl: URL.createObjectURL(blob), file, canShare };
    },
    doneMsg: isIOS ? 'Tap Save or Share to keep it' : '',
  };
}

function saveBlob(i) {
  const s = R.state[i];
  if (!s.blobUrl) return;
  const a = document.createElement('a');
  a.href = s.blobUrl;
  a.download = safeName(R.files[i].name);
  document.body.appendChild(a);
  a.click();
  a.remove();
}
function shareBlob(i) {
  const s = R.state[i];
  if (s.file && navigator.share) navigator.share({ files: [s.file] }).catch(() => {});
}

// =====================================================================
// Advanced settings
// =====================================================================
$('cfg').value = JSON.stringify(CFG, null, 2);
$('cfgSave').addEventListener('click', () => {
  try {
    const c = JSON.parse($('cfg').value);
    if (!Array.isArray(c.iceServers)) throw new Error('"iceServers" must be a list');
    localStorage.setItem('kfs.cfg', JSON.stringify(c));
    location.reload();
  } catch (e) { $('cfgMsg').textContent = 'Not valid: ' + e.message; }
});
$('cfgReset').addEventListener('click', () => { localStorage.removeItem('kfs.cfg'); location.reload(); });

// =====================================================================
// start
// =====================================================================
(async () => {
  renderStatus();
  if (ROLE === 'recv') await initReceiver();
  else await initSender();
  runChecks();
})();
window.addEventListener('hashchange', () => location.reload());
