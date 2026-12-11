// Service worker: streams incoming files straight into the browser's Downloads,
// so very large files never have to fit in memory. It never touches the network.
const streams = new Map();

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('message', (e) => {
  const d = e.data;
  if (!d || d.t !== 'dl') return;
  const port = e.ports[0];
  let ctrl;
  let waiting = null; // seq of a chunk whose ack is held back until the stream drains

  const stream = new ReadableStream(
    {
      start(c) { ctrl = c; },
      pull() {
        if (waiting !== null) { const s = waiting; waiting = null; port.postMessage({ t: 'ok', seq: s }); }
      },
      cancel() { port.postMessage({ t: 'cancel' }); },
    },
    new ByteLengthQueuingStrategy({ highWaterMark: 8 * 1024 * 1024 })
  );

  port.onmessage = (ev) => {
    const m = ev.data;
    if (m.t === 'chunk') {
      ctrl.enqueue(new Uint8Array(m.data));
      if (ctrl.desiredSize > 0) port.postMessage({ t: 'ok', seq: m.seq });
      else waiting = m.seq;
    } else if (m.t === 'end') {
      ctrl.close();
    } else if (m.t === 'abort') {
      try { ctrl.error(new Error('aborted')); } catch (_) {}
    }
  };

  streams.set(d.id, { stream, name: d.name, size: d.size });
  port.postMessage({ t: 'ready' });
});

self.addEventListener('fetch', (e) => {
  const m = new URL(e.request.url).pathname.match(/\/__dl\/([A-Za-z0-9_-]+)$/);
  if (!m) return; // everything else goes to the network as normal
  const entry = streams.get(m[1]);
  if (!entry) { e.respondWith(new Response('Download expired', { status: 404 })); return; }
  streams.delete(m[1]);
  const headers = {
    'Content-Type': 'application/octet-stream',
    'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(entry.name),
    'X-Content-Type-Options': 'nosniff',
  };
  if (entry.size != null) headers['Content-Length'] = String(entry.size);
  e.respondWith(new Response(entry.stream, { headers }));
});
