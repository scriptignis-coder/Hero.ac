// Per-player scanner download:  GET /dl/ABCD2345
// Streams the scanner .exe named "HeRoShield-ABCD2345.exe" — the scanner reads the PIN from its file name.
// Since v4.6 the file itself is NOT changed: every player gets the exact same bytes (same SHA-256), so
// Windows Defender / SmartScreen can build reputation for it and a code signature stays valid.
// (SCANNER_EMBED_PIN=1 in Render brings back the old "PIN appended to the file" behaviour.)
// The .exe comes from SCANNER_EXE_URL (default: the GitHub release) and is cached on disk for 10 min.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';
import { sb, enc } from './_lib.js';

const SRC = () => process.env.SCANNER_EXE_URL
  || 'https://github.com/scriptignis-coder/SouthSide/releases/download/v1.0/HeRoShield.exe';
const CACHE = path.join(os.tmpdir(), 'heroshield-scanner.exe');
const TAG = CACHE + '.tag';          // the upstream version tag of what is in CACHE
const SOFT_AGE = 30 * 1000;          // don't even ask upstream more than once per 30s
const HARD_AGE = 10 * 60 * 1000;     // after this, re-serve only once the version is confirmed
let inflight = null;
let lastCheck = 0;

// A small tag that changes whenever the uploaded .exe changes: ETag, else Last-Modified + size.
function tagFrom(headers) {
  const etag = headers.get('etag');
  const lm = headers.get('last-modified');
  const len = headers.get('content-length');
  return (etag || lm || '') + '|' + (len || '');
}
const readTag = () => { try { return fs.readFileSync(TAG, 'utf8'); } catch { return null; } };

// Ask GitHub what version is there now, without downloading the whole file.
async function upstreamTag() {
  // HEAD first; some CDNs answer HEAD with no length, so fall back to a 1-byte ranged GET.
  try {
    const h = await fetch(SRC(), { method: 'HEAD', redirect: 'follow', headers: { 'User-Agent': 'HeRoShield-site' } });
    if (h.ok) { const t = tagFrom(h.headers); if (t !== '|') return t; }
  } catch {}
  try {
    const g = await fetch(SRC(), { redirect: 'follow', headers: { 'User-Agent': 'HeRoShield-site', Range: 'bytes=0-0' } });
    if (g.ok || g.status === 206) {
      const cr = g.headers.get('content-range');          // "bytes 0-0/12345678" -> total
      const total = cr && cr.includes('/') ? cr.split('/')[1] : g.headers.get('content-length');
      try { g.body && g.body.cancel && g.body.cancel(); } catch {}
      return (g.headers.get('etag') || g.headers.get('last-modified') || '') + '|' + (total || '');
    }
  } catch {}
  return null;
}

async function fetchExe() {
  if (!inflight) {
    inflight = (async () => {
      const r = await fetch(SRC(), { redirect: 'follow', headers: { 'User-Agent': 'HeRoShield-site' } });
      if (!r.ok || !r.body) throw new Error(`scanner download failed (${r.status})`);
      const tmp = CACHE + '.' + process.pid + '.part';
      await pipeline(Readable.fromWeb(r.body), fs.createWriteStream(tmp));
      if (fs.statSync(tmp).size < 100000) throw new Error('scanner file too small — check SCANNER_EXE_URL');
      fs.renameSync(tmp, CACHE);
      try { fs.writeFileSync(TAG, tagFrom(r.headers)); } catch {}
      return fs.statSync(CACHE).size;
    })().finally(() => { inflight = null; });
  }
  return inflight;
}

// Serve the newest .exe. We trust the disk cache for 30s; after that we check the upstream
// version tag and only re-download when the uploaded file actually changed — so a new release
// is picked up on the next download, not 10 minutes later, and the PIN link never lags the
// plain link. ?fresh=1 forces a re-check now.
async function getExe(force = false) {
  let st = null;
  try { st = fs.statSync(CACHE); } catch {}
  const have = st && st.size > 100000;
  const age = have ? Date.now() - st.mtimeMs : Infinity;

  if (have && !force && age < SOFT_AGE) return st.size;

  // Rate-limit the upstream check unless forced.
  if (have && !force && (Date.now() - lastCheck) < SOFT_AGE && age < HARD_AGE) return st.size;
  lastCheck = Date.now();

  let want = null;
  try { want = await upstreamTag(); } catch {}

  // Upstream unreachable: keep serving what we have rather than failing the player.
  if (!want) {
    if (have) return st.size;
    return fetchExe();
  }
  // Same version as on disk → just serve it (and freshen the mtime so we back off again).
  if (have && readTag() === want) {
    try { fs.utimesSync(CACHE, new Date(), new Date()); } catch {}
    return st.size;
  }
  // Changed (or nothing cached) → pull the new one.
  return fetchExe();
}

const page = (res, code, title, text) => {
  res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HeRo Shield</title>
  <body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#070809;color:#e8ecff;font:15px Inter,system-ui,sans-serif;padding:20px">
  <div style="max-width:420px;text-align:center;background:#0e1219;border:1px solid rgba(125,180,255,.14);border-radius:18px;padding:30px">
  <div style="font-weight:700;font-size:18px;margin-bottom:14px">HeRo <span style="color:#7dd3fc">Shield</span></div>
  <h2 style="margin:0 0 10px">${title}</h2><p style="color:#8a93a8;line-height:1.6;margin:0">${text}</p></div></body>`);
};

const escH = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// v37: the link staff send (/dl/PIN) opens this page first. The player sees who asks for the
// check, what will be read and what never will, and only then downloads the scanner.
function checkPage(res, pin, requester) {
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' });
  const P = escH(pin), R = escH(requester || 'server staff');
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>System Check · HeRo Shield</title><meta name="robots" content="noindex"><meta name="theme-color" content="#09090b"><link rel="icon" href="/assets/hero-icon.png">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&family=JetBrains+Mono:wght@500;700&display=swap">
<style>
:root{--line:rgba(255,255,255,.08);--line2:rgba(255,255,255,.15);--text:#f4f5f7;--mut:#a1a6b0;--dim:#6b7079;--blue:#4c8dff;--blue2:#a9c6ff;--mono:"JetBrains Mono",Consolas,monospace;color-scheme:dark}
*{box-sizing:border-box}html{background:#09090b}
body{margin:0;min-height:100vh;background:transparent;color:var(--text);font:15px/1.6 Inter,-apple-system,"Segoe UI",system-ui,sans-serif;-webkit-font-smoothing:antialiased}
a{color:inherit;text-decoration:none}
.wrap{max-width:920px;margin:0 auto;padding:22px max(18px,env(safe-area-inset-right,0px)) 70px max(18px,env(safe-area-inset-left,0px))}
.top{display:flex;justify-content:center;margin-bottom:30px}
.brand{display:flex;align-items:center;gap:10px;padding:7px 16px 7px 8px;border:1px solid var(--line2);border-radius:999px;background:rgba(14,15,19,.72);backdrop-filter:blur(14px);font-weight:800;font-size:12.5px;letter-spacing:.16em;text-transform:uppercase}
.brand img{width:26px;height:26px;border-radius:50%;box-shadow:0 0 14px rgba(76,141,255,.55)}
.brand b{color:#7fb0ff}
.glass{position:relative;border-radius:20px;background:linear-gradient(180deg,rgba(255,255,255,.045),rgba(255,255,255,.012));border:1px solid var(--line);box-shadow:inset 0 1px 0 rgba(255,255,255,.05)}
.glass:before{content:"";position:absolute;inset:-1px;border-radius:inherit;padding:1px;background:linear-gradient(160deg,rgba(255,255,255,.22),transparent 35%,transparent 70%,rgba(76,141,255,.25));-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask-composite:exclude;pointer-events:none}
.hero{padding:28px}
.req{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;color:var(--mut);font-size:13px}
.req b{color:var(--text)}
.chip{display:inline-flex;align-items:center;gap:8px;font-size:11px;font-weight:800;letter-spacing:.18em;text-transform:uppercase;border:1px solid var(--line2);background:rgba(255,255,255,.03);padding:6px 12px;border-radius:999px}
.chip i{width:6px;height:6px;border-radius:50%;background:#fff;box-shadow:0 0 10px #fff;animation:pulse 1.8s infinite}
@keyframes pulse{50%{opacity:.35}}
h1{margin:20px 0 4px;font-size:clamp(40px,7vw,64px);line-height:1;font-weight:900;letter-spacing:-.045em;
  background:linear-gradient(100deg,transparent 40%,rgba(255,255,255,.95) 50%,transparent 60%) 130% 0/250% 100% no-repeat,linear-gradient(180deg,#fff 0%,#e9ebef 38%,#8b909b 55%,#d9dce2 75%,#fff 100%);
  -webkit-background-clip:text;background-clip:text;color:transparent;animation:sweep 6s ease-in-out 2.6s infinite}
@keyframes sweep{0%{background-position:130% 0,0 0}60%,100%{background-position:-60% 0,0 0}}
.sub{color:var(--mut);margin:10px 0 22px}
.pinrow{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;background:rgba(0,0,0,.35);border:1px solid var(--line);border-radius:16px;padding:18px 20px}
.pinrow small{display:block;font-size:10.5px;font-weight:800;letter-spacing:.2em;color:var(--dim);text-transform:uppercase;margin-bottom:8px}
.pin{display:flex;gap:6px}
.pin span{display:grid;place-items:center;width:34px;height:42px;border-radius:9px;border:1px solid var(--line2);background:rgba(255,255,255,.04);font:700 20px var(--mono);box-shadow:inset 0 1px 0 rgba(255,255,255,.08)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:10px;padding:14px 24px;border-radius:14px;font-weight:800;font-size:15px;background:linear-gradient(180deg,#fff,#d9dce2);color:#0a0b0d;box-shadow:0 10px 34px rgba(76,141,255,.28),inset 0 -2px 0 rgba(0,0,0,.12);transition:transform .15s}
.btn:hover{transform:translateY(-1px)}.btn:focus-visible{outline:2px solid var(--blue2);outline-offset:3px}
.btn svg{width:18px;height:18px}
.note{font-size:12.5px;color:var(--dim);margin-top:12px}
.steps{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:14px 0}
.step{padding:18px}
.step i{display:inline-grid;place-items:center;width:30px;height:30px;border-radius:50%;border:1px solid var(--line2);font:700 12px var(--mono);font-style:normal}
.step b{display:block;margin:14px 0 4px;font-size:15px}.step p{margin:0;color:var(--mut);font-size:13.5px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:12px}.two>div{padding:22px}
.two h3{margin:0 0 12px;font-size:15px;display:flex;gap:9px;align-items:center}
.two h3 em{width:9px;height:9px;border-radius:50%;font-style:normal}
.ok h3 em{background:#5fe0a8;box-shadow:0 0 10px #5fe0a8}.no h3 em{background:#ff5d6c;box-shadow:0 0 10px #ff5d6c}
.two ul{margin:0;padding:0;list-style:none;color:#c9cdd5;font-size:13.5px;display:grid;gap:9px}
.two li{display:flex;gap:10px}.two li:before{content:"";flex:none;width:5px;height:5px;margin-top:8px;border-radius:50%;background:var(--dim)}
.faq{margin-top:12px;padding:6px 0}
.faq details{border-top:1px solid var(--line)}.faq details:first-child{border-top:0}
.faq summary{list-style:none;cursor:pointer;display:flex;justify-content:space-between;gap:14px;padding:16px 22px;font-weight:700;font-size:14.5px}
.faq summary::-webkit-details-marker{display:none}.faq summary:after{content:"+";color:var(--mut);font-size:20px;line-height:1;transition:transform .2s}
.faq details[open] summary:after{transform:rotate(45deg)}.faq p{margin:0;padding:0 22px 16px;color:var(--mut);font-size:13.5px}
.rv{opacity:0;transform:translateY(22px);filter:blur(6px);transition:opacity .8s cubic-bezier(.2,.8,.2,1),transform .8s cubic-bezier(.2,.8,.2,1),filter .8s}
body.ready .rv{opacity:1;transform:none;filter:none}
/* intro */
#intro{position:fixed;inset:0;z-index:100;display:grid;place-items:center;background:#09090b;transition:opacity .7s ease,visibility .7s}
#intro.out{opacity:0;visibility:hidden}
.in-box{display:grid;justify-items:center;gap:14px;text-align:center;transition:transform .7s cubic-bezier(.6,0,.2,1)}
#intro.out .in-box{transform:scale(1.08)}
.in-box svg{width:120px;height:120px;filter:drop-shadow(0 0 18px rgba(61,139,255,.7))}
.in-box .d{fill:none;stroke-linecap:round;stroke-dasharray:var(--l);stroke-dashoffset:var(--l);animation:draw 1.1s cubic-bezier(.6,0,.2,1) forwards}
@keyframes draw{to{stroke-dashoffset:0}}
.in-box .dot{opacity:0;animation:pop .4s ease 1s forwards}
@keyframes pop{0%{opacity:0;transform:scale(.2)}70%{opacity:1;transform:scale(1.3)}100%{opacity:1;transform:scale(1)}}
.in-t{font-size:34px;font-weight:900;letter-spacing:-.03em;background:linear-gradient(180deg,#fff,#e9ebef 40%,#8b909b 58%,#fff);-webkit-background-clip:text;background-clip:text;color:transparent;opacity:0;transform:translateY(10px);animation:up .6s ease .7s forwards}
.in-s{font:700 11px var(--mono);letter-spacing:.3em;color:var(--mut);text-transform:uppercase;opacity:0;animation:up .6s ease .95s forwards}
@keyframes up{to{opacity:1;transform:none}}
.in-bar{width:180px;height:2px;border-radius:2px;background:rgba(255,255,255,.08);overflow:hidden;margin-top:6px}
.in-bar i{display:block;height:100%;width:0;background:linear-gradient(90deg,#fff,#a9c6ff,#4c8dff);box-shadow:0 0 10px #4c8dff;animation:fill 1.7s cubic-bezier(.4,0,.2,1) .2s forwards}
@keyframes fill{to{width:100%}}
.in-skip{position:absolute;bottom:max(22px,env(safe-area-inset-bottom,0px));font-size:12px;color:var(--dim)}
@media(max-width:760px){.steps{grid-template-columns:1fr 1fr}.two{grid-template-columns:1fr}.hero{padding:20px}.pin span{width:28px;height:36px;font-size:17px}}
@media(max-width:420px){.steps{grid-template-columns:1fr}.btn{width:100%}}
@media(hs-reduced-motion){#intro{display:none}*{animation:none!important;transition:none!important}.rv{opacity:1;transform:none;filter:none}}
</style></head><body>
<div id="intro" role="presentation">
  <div class="in-box">
    <svg viewBox="0 0 200 200" aria-hidden="true">
      <circle cx="96" cy="88" r="40" fill="rgba(27,79,184,.25)"/>
      <path class="d" style="--l:300" d="M147.4 108.4 A55 55 0 1 0 127.5 133.1" stroke="#5aa8ff" stroke-width="5"/>
      <circle class="d" style="--l:252" cx="96" cy="88" r="40" stroke="#8cc3ff" stroke-width="4"/>
      <path class="d" style="--l:150" d="M124.3 116.3 L165.3 157.3 L155.4 167.2 L114.4 126.2 Z" stroke="#5aa8ff" stroke-width="4" stroke-linejoin="round"/>
      <circle class="dot" cx="147.4" cy="108.4" r="6" fill="#fff" style="transform-origin:147px 108px"/>
    </svg>
    <div class="in-t">HeRo Shield</div>
    <div class="in-s">System check · PIN ${P}</div>
    <div class="in-bar"><i></i></div>
  </div>
  <div class="in-skip">Click to skip</div>
</div>
<div class="wrap">
<div class="top rv"><a class="brand" href="/"><img src="/assets/hero-icon.png" alt=""><span><b>HeRo</b> Shield</span></a></div>
<div class="glass hero rv">
  <div class="req"><span>PC check requested by <b>${R}</b></span><span class="chip"><i></i>Consent required</span></div>
  <h1>System Check</h1>
  <p class="sub">Read what the scanner does, then download it and type your PIN.</p>
  <div class="pinrow"><div><small>Your scan PIN</small><div class="pin">${[...String(pin)].map((c) => `<span>${escH(c)}</span>`).join('')}</div></div>
    <a class="btn" href="/dl/${P}?get=1" download><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m0 0-5-5m5 5 5-5M4 21h16"/></svg>Download scanner</a></div>
  <div class="note">Windows 10 or 11. The scanner is the same file for every player.</div>
</div>
<div class="steps">
  <div class="glass step rv"><i>1</i><b>Download</b><p>Use the button above to get the scanner.</p></div>
  <div class="glass step rv"><i>2</i><b>Run as administrator</b><p>Right-click the file and choose Run as administrator, so it can read Windows history.</p></div>
  <div class="glass step rv"><i>3</i><b>Read and press Start</b><p>Type your PIN, read the consent text and press Start scan. You can close it instead and nothing is read.</p></div>
  <div class="glass step rv"><i>4</i><b>Wait for 100%</b><p>Keep it open until it says the report was sent. Staff see the result right away.</p></div>
</div>
<div class="two">
  <div class="glass ok rv"><h3><em></em>What the scanner reads</h3><ul>
    <li>Programs that are running and that ran before (Prefetch, BAM, AmCache, Program Compatibility Assistant)</li>
    <li>Files created, renamed or deleted recently (NTFS change journal, recycle bin)</li>
    <li>Names, hashes and code of program files, to match known cheats</li>
    <li>USB drives, devices, drivers, services, startup entries and scheduled tasks</li>
    <li>Windows Defender history, exclusions and event-log clears</li>
    <li>Game files and mods, and the Discord servers in the Discord cache</li>
    <li>Signs that traces were cleaned or hidden before the check</li>
  </ul></div>
  <div class="glass no rv"><h3><em></em>What it never reads</h3><ul>
    <li>Passwords, Discord or Steam login tokens and browser cookies</li>
    <li>Your messages and the content of your documents</li>
    <li>Screenshots or screen recording</li>
    <li>Browser searches and downloads, unless you tick the box in the scanner</li>
  </ul>
  <p class="note">The staff report includes your Discord ID and IP address, as the scanner tells you before you press Start.</p></div>
</div>
<div class="glass faq rv">
  <details><summary>Windows shows a warning when I open it</summary><p>SmartScreen warns about new programs that few people have run yet. Choose More info, then Run anyway, or ask staff first if you are unsure.</p></details>
  <details><summary>The scan stopped or I closed it</summary><p>Ask staff for a new link. Each PIN works for one scan.</p></details>
</div>
</div>
<script>
(function(){
  var intro=document.getElementById('intro'),done=false;
  function go(){if(done)return;done=true;intro.classList.add('out');
    var rv=document.querySelectorAll('.rv');for(var i=0;i<rv.length;i++)rv[i].style.transitionDelay=Math.min(i,8)*70+'ms';
    document.body.classList.add('ready');setTimeout(function(){intro.remove()},800);}
  if(matchMedia('(hs-reduced-motion)').matches){go();}
  else{setTimeout(go,2100);intro.addEventListener('click',go);addEventListener('keydown',go,{once:true});}
})();
</script>
<script src="/assets/hs-fx.js?v=41" defer></script>
</body></html>`);
}

export async function handleDownload(req, res, rawPin) {
  const pin = String(rawPin || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
  let row;
  try {
    const rows = await sb(`scan_pins?pin=eq.${enc(pin)}&select=id,used,license_id`)
      .catch(() => sb(`scan_pins?pin=eq.${enc(pin)}&select=id,used`));
    row = rows && rows[0];
  } catch (e) {
    console.error('download lookup', e.message);
    return page(res, 500, 'Server error', 'Try again in a minute.');
  }
  if (!row) return page(res, 404, 'Invalid link', 'This download link does not exist. Ask staff for a new one.');
  if (row.used) return page(res, 410, 'Check already done', 'This PIN was already used. Ask staff for a new link.');

  // the file itself only with ?get=1 (the button on the page); the plain link shows the page
  const wantsFile = /[?&]get=1(&|$)/.test(String(req.url || ''));
  if (!wantsFile) {
    let requester = null;
    try {
      if (row.license_id) {
        const l = await sb(`scanner_licenses?id=eq.${enc(row.license_id)}&select=label&limit=1`);
        requester = l?.[0]?.label || null;
      }
    } catch { }
    return checkPage(res, pin, requester);
  }

  const force = /[?&]fresh=1(&|$)/.test(String(req.url || ''));
  let size;
  try { size = await getExe(force); } catch (e) {
    console.error('scanner download', e.message);
    return page(res, 502, 'Scanner not available', 'Staff: upload HeRoShield.exe to your GitHub release (or set SCANNER_EXE_URL in Render).');
  }

  const proto = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim();
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const tail = process.env.SCANNER_EMBED_PIN === '1' ? Buffer.from(`\nHEROPIN:${pin}|API:${proto}://${host}\n`, 'ascii') : Buffer.alloc(0);
  res.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Content-Disposition': `attachment; filename="HeRoShield-${pin}.exe"`,
    'Content-Length': size + tail.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  const rs = fs.createReadStream(CACHE);
  rs.on('error', () => res.destroy());
  rs.pipe(res, { end: false });
  rs.on('end', () => res.end(tail.length ? tail : undefined));
}
