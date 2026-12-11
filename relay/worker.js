// Kerbeors Share relay: a fallback route over HTTPS/WebSocket (port 443) for networks that
// block peer-to-peer. It only pairs a sender with a receiver and forwards bytes. Everything it
// sees is already AES-256-GCM encrypted with a key it never receives. Nothing is stored.
import { DurableObject } from 'cloudflare:workers';

const ROOM_RE = /^kfs[A-Za-z0-9]{8,40}$/;
const ID_RE = /^[A-Za-z0-9]{6,40}$/;

function allowedOrigin(req, env) {
  const origin = req.headers.get('Origin') || '';
  const list = (env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  return list.length === 0 || list.includes(origin);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === '/health') {
      return new Response('ok', { headers: { 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' } });
    }
    if (url.pathname !== '/ws') return new Response('Not found', { status: 404 });
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('Expected WebSocket', { status: 426 });
    if (!allowedOrigin(req, env)) return new Response('Origin not allowed', { status: 403 });
    const room = url.searchParams.get('room') || '';
    if (!ROOM_RE.test(room)) return new Response('Bad room', { status: 400 });
    const stub = env.ROOMS.get(env.ROOMS.idFromName(room));
    return stub.fetch(req);
  },
};

// One Room per share link. Sockets:
//   role=s   sender control socket: told when a receiver joins
//   role=r   receiver data socket (id = receiver id)
//   role=sd  sender data socket for one receiver (same id), and bytes are piped r <-> sd
export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sender = null;
    this.pairs = new Map(); // id -> { r, s }
  }

  async fetch(req) {
    const url = new URL(req.url);
    const role = url.searchParams.get('role');
    const id = url.searchParams.get('id') || '';
    const pair = new WebSocketPair();
    const client = pair[0], ws = pair[1];
    ws.accept();

    if (role === 's') {
      if (this.sender) { try { this.sender.close(4000, 'replaced'); } catch (_) {} }
      this.sender = ws;
      ws.addEventListener('message', (e) => { if (e.data === 'ping') ws.send('pong'); });
      ws.addEventListener('close', () => { if (this.sender === ws) this.sender = null; });
      // receivers that arrived before the sender (re)connected
      for (const [pid, p] of this.pairs) if (p.r && !p.s) ws.send(JSON.stringify({ ev: 'join', id: pid }));
    } else if ((role === 'r' || role === 'sd') && ID_RE.test(id)) {
      const me = role === 'r' ? 'r' : 's';
      const other = me === 'r' ? 's' : 'r';
      let p = this.pairs.get(id);
      if (!p) { p = { r: null, s: null }; this.pairs.set(id, p); }
      if (p[me]) { try { p[me].close(4000, 'replaced'); } catch (_) {} }
      p[me] = ws;

      if (me === 'r') {
        if (this.sender) this.sender.send(JSON.stringify({ ev: 'join', id }));
        else ws.send(JSON.stringify({ ev: 'nosender' }));
      }
      if (p.r && p.s) { p.r.send(JSON.stringify({ ev: 'ready' })); p.s.send(JSON.stringify({ ev: 'ready' })); }

      ws.addEventListener('message', (e) => {
        if (typeof e.data === 'string') { if (e.data === 'ping') ws.send('pong'); return; }
        const o = p[other];
        if (o) { try { o.send(e.data); } catch (_) {} }
      });
      ws.addEventListener('close', () => {
        if (p[me] !== ws) return;
        p[me] = null;
        const o = p[other];
        if (o) { try { o.close(4001, 'peer left'); } catch (_) {} }
        p[other] = null;
        this.pairs.delete(id);
      });
    } else {
      ws.close(4002, 'bad request');
    }
    return new Response(null, { status: 101, webSocket: client });
  }
}
