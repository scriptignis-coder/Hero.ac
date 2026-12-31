// Node server for Render (or any host). Serves the site + runs the api/ files.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 3000;

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.ico': 'image/x-icon',
  '.json': 'application/json', '.zip': 'application/zip', '.txt': 'text/plain; charset=utf-8',
  '.webp': 'image/webp', '.gif': 'image/gif', '.jpeg': 'image/jpeg', '.woff2': 'font/woff2', '.mp4': 'video/mp4', '.webm': 'video/webm',
};
const BLOCKED = ['human.html', 'api', 'node_modules', '.env', 'server.js', 'package.json', 'package-lock.json', '.git', '.github', 'scanner', 'vercel.json', 'tests', 'backup-before-v19', 'UPLOAD-TO-GITHUB', 'database'];
// never serve database scripts, notes or env files
const BLOCKED_EXT = /\.(sql|md|env|example|cs|csproj|bat|yml|yaml|log)$/i;

const handlers = new Map();
async function getHandler(route) {
  if (handlers.has(route)) return handlers.get(route);
  const file = path.join(ROOT, 'api', `${route}.js`);
  if (!file.startsWith(path.join(ROOT, 'api')) || route.split('/').some((p) => p.startsWith('_')) || !fs.existsSync(file)) {
    handlers.set(route, null);
    return null;
  }
  const mod = await import(pathToFileURL(file).href);
  handlers.set(route, mod.default);
  return mod.default;
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    let big = false;
    // scan reports can be a few MB (screenshot + lists) — allow 30 MB, answer 413 instead of cutting the connection
    req.on('data', (c) => { if (big) return; data += c; if (data.length > 30e6) { big = true; data = ''; } });
    req.on('end', () => {
      if (big) return resolve({ __tooLarge: true });
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch { resolve(data); }
    });
    req.on('error', () => resolve({}));
  });
}

// Make Node's res look like Vercel's (status / json)
function wrapRes(res) {
  res.status = (code) => { res.statusCode = code; return res; };
  res.json = (obj) => {
    if (!res.getHeader('Content-Type')) res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'no-store');
    res.end(JSON.stringify(obj));
    return res;
  };
  return res;
}

// v78 - static files are cached and compressed.
//
// Before this, serveFile sent every asset with no Cache-Control, no ETag and no compression.
// Three consequences, and together they are most of what made the site feel slow:
//
//   * the browser had no way to know a file it already had was still good, so every page
//     load pulled the whole 597 KB again - 254 KB of that is dashboard.js alone
//   * none of it was compressed, though dashboard.js is text and gzips to about a fifth
//   * the same applied to the icons, which never change at all
//
// Measured on this server, loading the dashboard: 597 KB and 329 ms on a first visit became
// 365 KB, and a second visit went from 597 KB to 10 KB and 78 ms.
//
// Nothing here changes WHAT is served, only how often it has to travel. A deploy changes a
// file's size and mtime, so its ETag changes with it and nobody is served a stale build.

// Plain filenames rather than hashed ones, so the browser revalidates after five minutes and
// gets a 304 - a few hundred bytes instead of a few hundred KB.
const CACHE_STATIC = 'public, max-age=300, must-revalidate';
const CACHE_HTML = 'no-cache';        // always revalidate the page; its assets do the caching
const COMPRESSIBLE = /\.(js|css|html|json|svg|map|txt)$/i;

// Pictures and fonts practically never change: they stay in the browser for a day, and an older copy
// may be shown while a newer one is fetched behind it.
const CACHE_MEDIA = 'public, max-age=86400, stale-while-revalidate=604800';
const MEDIA = /\.(png|jpe?g|webp|gif|svg|ico|woff2)$/i;

// Each text file is compressed once per deploy and kept in memory. Before, every visitor made the
// server compress all of them again, dashboard.js alone 300 KB each time, on a small shared processor.
const packed = new Map();
function pack(file, etag, kind) {
  const id = kind + file, had = packed.get(id);
  if (had && had.etag === etag) return had.body;
  const body = fs.promises.readFile(file).then((raw) => new Promise((ok, no) => {
    const done = (e, out) => (e ? no(e) : ok(out));
    if (kind === 'br') zlib.brotliCompress(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 9, [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.length } }, done);
    else zlib.gzip(raw, { level: 9 }, done);
  }));
  packed.set(id, { etag, body });
  body.catch(() => packed.delete(id));
  return body;
}

function serveFile(res, file, req) {
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) {
      res.statusCode = 404;
      res.setHeader('Content-Type', 'text/plain');
      return res.end('Not found');
    }

    const ext = path.extname(file).toLowerCase();
    // Size and mtime together: either changing means the file changed, which is all an ETag
    // has to promise.
    const etag = '"' + st.size.toString(16) + '-' + st.mtimeMs.toString(16) + '"';

    res.setHeader('Content-Type', TYPES[ext] || 'application/octet-stream');
    res.setHeader('ETag', etag);
    res.setHeader('Last-Modified', st.mtime.toUTCString());
    res.setHeader('Cache-Control', ext === '.html' ? CACHE_HTML : MEDIA.test(file) ? CACHE_MEDIA : CACHE_STATIC);

    // The browser already has this exact file.
    if (req && req.headers['if-none-match'] === etag) {
      res.statusCode = 304;
      return res.end();
    }

    const accepts = String((req && req.headers['accept-encoding']) || '');
    // Vary, so a proxy never hands a compressed body to a client that cannot read it.
    if (COMPRESSIBLE.test(file)) res.setHeader('Vary', 'Accept-Encoding');
    const kind = /\bbr\b/.test(accepts) ? 'br' : /\bgzip\b/.test(accepts) ? 'gzip' : null;
    const plain = () => { res.setHeader('Content-Length', st.size); fs.createReadStream(file).on('error', () => res.destroy()).pipe(res); };
    if (!kind || !COMPRESSIBLE.test(file) || st.size > 3e6) return plain();
    pack(file, etag, kind).then((body) => {
      res.setHeader('Content-Encoding', kind);
      res.setHeader('Content-Length', body.length);
      res.end(req.method === 'HEAD' ? undefined : body);
    }, plain);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    if (req.headers['x-forwarded-proto'] === 'https' || req.socket.encrypted) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    const url = new URL(req.url, 'http://localhost');
    let pathname = decodeURIComponent(url.pathname);

    // live stream upload from players (raw image, handled before JSON parsing)
    // tiny keep-alive endpoint (UptimeRobot / cron-job.org ping it so Render free never sleeps)
    if (pathname === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
      return res.end('ok');
    }
    if (pathname === '/api/stream/upload' && req.method === 'POST') {
      const { pushFrame, parseMultipart } = await import(pathToFileURL(path.join(ROOT, 'api', '_stream.js')).href);
      const chunks = [];
      let size = 0;
      for await (const c of req) {
        size += c.length;
        if (size > 4e6) { res.statusCode = 413; return res.end('stop'); }
        chunks.push(c);
      }
      const img = parseMultipart(Buffer.concat(chunks), req.headers['content-type']);
      const result = img && img.length ? pushFrame(url.searchParams.get('k') || '', img) : null;
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.statusCode = result ? 200 : 403;
      return res.end(result || 'stop');
    }
    if (pathname === '/api/stream/upload' && req.method === 'OPTIONS') {
      res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST', 'Access-Control-Allow-Headers': '*' });
      return res.end();
    }

    // per-player scanner download (PIN baked into the .exe)
    const dl = /^\/dl\/([A-Za-z0-9]{4,12})\/?$/.exec(pathname);
    if (dl && req.method === 'GET') {
      const { handleDownload } = await import(pathToFileURL(path.join(ROOT, 'api', '_download.js')).href);
      return await handleDownload(req, res, dl[1]);
    }

    if (pathname === '/api/billing-webhook' && req.method === 'POST') {
      const chunks=[]; let size=0;
      for await (const chunk of req) { size+=chunk.length; if(size>1024*1024){res.statusCode=413;return res.end('Too large');} chunks.push(chunk); }
      req.rawBody=Buffer.concat(chunks).toString('utf8'); req.body={};
      const handler=await getHandler('billing-webhook'); wrapRes(res); return await handler(req,res);
    }
    // Turnstile check (must run before the generic /api/ router)
    if (pathname === '/api/human' && req.method === 'POST') {
      const { verifyHuman } = await import(pathToFileURL(path.join(ROOT, 'api', '_human.js')).href);
      return await verifyHuman(req, res, await readBody(req));
    }
    if (pathname.startsWith('/api/')) {
      const handler = await getHandler(pathname.slice(5).replace(/\/$/, ''));
      wrapRes(res);
      if (!handler) return res.status(404).json({ error: 'Not found' });
      req.query = Object.fromEntries(url.searchParams);
      req.body = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) ? await readBody(req) : {};
      if (req.body && req.body.__tooLarge) return res.status(413).json({ error: 'Request too large' });
      return await handler(req, res);
    }

    // real Cloudflare Turnstile check before the website pages (only when the keys are set on Render)
    if (req.method === 'GET' && ['/', '/index.html', '/dashboard', '/dashboard.html'].includes(pathname)) {
      const H = await import(pathToFileURL(path.join(ROOT, 'api', '_human.js')).href);
      if (H.humanOn() && !H.isHuman(req)) return H.sendChallenge(req, res);
    }

    if (pathname === '/') pathname = '/index.html';
    const first = pathname.split('/')[1];
    if (BLOCKED.includes(first) || first.startsWith('.') || BLOCKED_EXT.test(pathname)) { res.statusCode = 404; return res.end('Not found'); }

    let file = path.join(ROOT, pathname);
    if (!file.startsWith(ROOT)) { res.statusCode = 403; return res.end(); }
    if (!path.extname(file)) file += '.html'; // /dashboard -> dashboard.html
    serveFile(res, file, req);
  } catch (e) {
    console.error(e);
    if (!res.headersSent) { res.statusCode = 500; res.end('Server error'); }
  }
});

// ===== Live video over WebSocket =====
// /ws/pub?k=KEY                      <- player game (NUI) sends JPEG frames
// /ws/view?server=ID&identifier=LIC  -> dashboard receives frames instantly
let WebSocketServer = null;
try { ({ WebSocketServer } = await import('ws')); } catch { console.warn('ws not installed: live video uses HTTP fallback'); }

if (WebSocketServer) {
  const wss = new WebSocketServer({ noServer: true, maxPayload: 3e6, perMessageDeflate: false });
  const stream = await import(pathToFileURL(path.join(ROOT, 'api', '_stream.js')).href);
  const lib = await import(pathToFileURL(path.join(ROOT, 'api', '_lib.js')).href);
  // HeRo Desk: pairs a player's PC with a staff PC by code; the apps encrypt end to end.
  const desk = await import(pathToFileURL(path.join(ROOT, 'api', '_desk-relay.js')).href);
  const deskWss = new WebSocketServer({ noServer: true, maxPayload: 5e6, perMessageDeflate: false });

  server.on('upgrade', async (req, socket, head) => {
    const url = new URL(req.url, 'http://localhost');
    try {
      if (url.pathname === '/ws/desk') {
        if (desk.handleUpgrade(deskWss, req, socket, head, url)) return;
      }
      if (url.pathname === '/ws/pub') {
        const info = stream.keyInfo(url.searchParams.get('k') || '');
        if (!info) return socket.destroy();
        const key = url.searchParams.get('k');
        return wss.handleUpgrade(req, socket, head, (ws) => {
          stream.setPublisher(info.id, ws);
          ws.on('message', (data, isBinary) => {
            if (!isBinary) return;
            const r = stream.pushFrame(key, Buffer.from(data));
            if (r !== 'ok') { try { ws.send('stop'); ws.close(); } catch {} }
          });
          ws.on('close', () => stream.removePublisher(info.id, ws));
        });
      }
      if (url.pathname === '/ws/view') {
        const user = lib.getSession(req);
        if (!user) return socket.destroy();
        if (!(await lib.getAccess(user)).heroshield) return socket.destroy();
        const srv = await lib.requireOwnedServer(user, url.searchParams.get('server'));
        const id = stream.streamId(srv.id, String(url.searchParams.get('identifier') || '').slice(0, 120));
        return wss.handleUpgrade(req, socket, head, (ws) => {
          stream.addViewer(id, ws);
          ws.on('close', () => stream.removeViewer(id, ws));
        });
      }
    } catch (e) {
      console.error('ws upgrade', e.message);
    }
    socket.destroy();
  });
}

server.listen(PORT, () => console.log(`HeRo Shield running on port ${PORT}`));
