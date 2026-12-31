// HeRo Desk relay.
//
// The player's PC (the "host") opens /ws/desk?role=host&code=CODE and waits.
// A staff PC (a "viewer") opens /ws/desk?role=view&code=CODE.
// The relay only pairs the two sockets and passes bytes along. Everything after the
// first handshake is encrypted end to end by the apps, so the relay cannot read the
// screen, the keys, the files or the chat. It only sees who is connected to which code.
//
// Wire format
//   viewer -> relay -> host   : the relay adds 1 byte in front: the viewer's id (1..250)
//   host   -> relay -> viewer : the host puts the viewer's id in byte 0, the relay strips it
//   relay  -> host (text)     : {"t":"join","v":id,"ip":"x.x.x.0"} / {"t":"leave","v":id}
//   host   -> relay (text)    : {"t":"kick","v":id}
//   relay  -> any  (text)     : {"t":"ping"}  every 25 s so proxies keep the line open

const CODE_RE = /^[A-Z0-9]{12}$/;
const MAX_VIEWERS = 4;           // per code
const MAX_SOCKETS_PER_IP = 10;
const JOINS_PER_MIN_PER_IP = 30; // stops anyone from trying codes one after another
const MAX_BUFFER = 48 * 1024 * 1024;

const rooms = new Map();         // code -> { host, viewers: Map<id, ws>, next }
const perIp = new Map();         // ip -> open sockets
const joins = new Map();         // ip -> [timestamps]

function ipOf(req) {
  const f = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return f || req.socket.remoteAddress || '?';
}
const maskIp = (ip) => String(ip).replace(/^::ffff:/, '').replace(/\.\d+$/, '.0').replace(/:[0-9a-f]*$/i, ':0');

function tooManyJoins(ip) {
  const now = Date.now();
  const list = (joins.get(ip) || []).filter((t) => now - t < 60_000);
  list.push(now);
  joins.set(ip, list);
  return list.length > JOINS_PER_MIN_PER_IP;
}

function track(ip, ws) {
  perIp.set(ip, (perIp.get(ip) || 0) + 1);
  ws.on('close', () => {
    const n = (perIp.get(ip) || 1) - 1;
    if (n <= 0) perIp.delete(ip); else perIp.set(ip, n);
  });
}

function safeSend(ws, data, binary) {
  if (!ws || ws.readyState !== 1) return;
  if (ws.bufferedAmount > MAX_BUFFER) { try { ws.close(4008, 'too slow'); } catch {} return; }
  try { ws.send(data, { binary }); } catch {}
}

setInterval(() => {
  for (const r of rooms.values()) {
    safeSend(r.host, '{"t":"ping"}', false);
    for (const v of r.viewers.values()) safeSend(v, '{"t":"ping"}', false);
  }
  const now = Date.now();
  for (const [ip, l] of joins) if (!l.some((t) => now - t < 60_000)) joins.delete(ip);
}, 25_000).unref();

export function stats() {
  let viewers = 0;
  for (const r of rooms.values()) viewers += r.viewers.size;
  return { hosts: rooms.size, viewers };
}

// Called from server.js on an HTTP upgrade to /ws/desk. Returns true when handled.
export function handleUpgrade(wss, req, socket, head, url) {
  const role = url.searchParams.get('role');
  const code = String(url.searchParams.get('code') || '').toUpperCase();
  const ip = ipOf(req);
  if (!CODE_RE.test(code) || (role !== 'host' && role !== 'view')) { socket.destroy(); return true; }
  if ((perIp.get(ip) || 0) >= MAX_SOCKETS_PER_IP) { socket.destroy(); return true; }

  wss.handleUpgrade(req, socket, head, (ws) => {
    track(ip, ws);
    if (role === 'host') return asHost(ws, code);
    return asViewer(ws, code, ip);
  });
  return true;
}

function asHost(ws, code) {
  const old = rooms.get(code);
  if (old && old.host && old.host.readyState === 1) { ws.close(4009, 'code in use'); return; }
  const room = { host: ws, viewers: new Map(), next: 1 };
  rooms.set(code, room);
  safeSend(ws, '{"t":"ready"}', false);

  ws.on('message', (data, isBinary) => {
    if (!isBinary) {
      let m; try { m = JSON.parse(String(data)); } catch { return; }
      if (m && m.t === 'kick') {
        const v = room.viewers.get(Number(m.v));
        if (v) { try { v.close(4003, 'disconnected by the other PC'); } catch {} }
      }
      return;
    }
    const buf = Buffer.from(data);
    if (buf.length < 2) return;
    const v = room.viewers.get(buf[0]);
    if (v) safeSend(v, buf.subarray(1), true);
  });
  ws.on('close', () => {
    if (rooms.get(code) === room) rooms.delete(code);
    for (const v of room.viewers.values()) { try { v.close(4004, 'the other PC closed HeRo Desk'); } catch {} }
  });
}

function asViewer(ws, code, ip) {
  if (tooManyJoins(ip)) { ws.close(4029, 'too many tries, wait a minute'); return; }
  const room = rooms.get(code);
  if (!room || !room.host || room.host.readyState !== 1) { ws.close(4004, 'no PC is online with this code'); return; }
  if (room.viewers.size >= MAX_VIEWERS) { ws.close(4010, 'this PC already has the most viewers'); return; }

  let id = 0;
  for (let i = 0; i < 250 && !id; i++) {
    const c = ((room.next + i - 1) % 250) + 1;
    if (!room.viewers.has(c)) id = c;
  }
  if (!id) { ws.close(4010, 'busy'); return; }
  room.next = (id % 250) + 1;
  room.viewers.set(id, ws);
  safeSend(room.host, JSON.stringify({ t: 'join', v: id, ip: maskIp(ip) }), false);
  safeSend(ws, '{"t":"ready"}', false);

  ws.on('message', (data, isBinary) => {
    if (!isBinary) return;
    const buf = Buffer.from(data);
    const out = Buffer.allocUnsafe(buf.length + 1);
    out[0] = id;
    buf.copy(out, 1);
    safeSend(room.host, out, true);
  });
  ws.on('close', () => {
    if (room.viewers.get(id) === ws) room.viewers.delete(id);
    safeSend(room.host, JSON.stringify({ t: 'leave', v: id }), false);
  });
}
