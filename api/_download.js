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
const MAX_AGE = 10 * 60 * 1000; // a new release is picked up within 10 minutes
let inflight = null;

async function getExe() {
  try {
    const st = fs.statSync(CACHE);
    if (Date.now() - st.mtimeMs < MAX_AGE && st.size > 100000) return st.size;
  } catch {}
  if (!inflight) {
    inflight = (async () => {
      const r = await fetch(SRC(), { redirect: 'follow', headers: { 'User-Agent': 'HeRoShield-site' } });
      if (!r.ok || !r.body) throw new Error(`scanner download failed (${r.status})`);
      const tmp = CACHE + '.' + process.pid + '.part';
      await pipeline(Readable.fromWeb(r.body), fs.createWriteStream(tmp));
      if (fs.statSync(tmp).size < 100000) throw new Error('scanner file too small — check SCANNER_EXE_URL');
      fs.renameSync(tmp, CACHE);
      return fs.statSync(CACHE).size;
    })().finally(() => { inflight = null; });
  }
  return inflight;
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
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>System Check · HeRo Shield</title><meta name="robots" content="noindex"><link rel="icon" href="/assets/hero-icon.png">
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:#04060b;color:#e7ecf7;font:15px/1.55 Inter,"Segoe UI",system-ui,sans-serif;
background-image:radial-gradient(900px 520px at 50% -120px,rgba(47,110,255,.28),transparent 70%),radial-gradient(700px 400px at 90% 110%,rgba(47,110,255,.12),transparent 70%)}
a{color:inherit}.wrap{max-width:880px;margin:0 auto;padding:22px 18px 60px}
.top{display:flex;align-items:center;justify-content:center;gap:10px;margin-bottom:26px}
.brand{display:flex;align-items:center;gap:10px;padding:8px 16px;border:1px solid rgba(120,160,255,.16);border-radius:999px;background:rgba(10,14,24,.7);font-weight:700;letter-spacing:.3px}
.brand img{width:22px;height:22px}
.card{background:linear-gradient(180deg,rgba(16,22,36,.92),rgba(9,12,20,.92));border:1px solid rgba(120,160,255,.14);border-radius:18px;padding:26px;box-shadow:0 0 0 1px rgba(0,0,0,.3),0 30px 80px -30px rgba(47,110,255,.35)}
.req{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;color:#8f9bb3;font-size:13px}
.req b{color:#e7ecf7}.chip{font-size:11px;font-weight:700;letter-spacing:1.4px;text-transform:uppercase;color:#7fb0ff;border:1px solid rgba(127,176,255,.35);background:rgba(47,110,255,.1);padding:5px 10px;border-radius:999px}
h1{font-size:40px;line-height:1.1;margin:18px 0 6px;letter-spacing:-.5px}.sub{color:#8f9bb3;margin:0 0 20px}
.pinrow{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;background:#070a12;border:1px solid rgba(120,160,255,.12);border-radius:14px;padding:16px 18px}
.pinrow small{display:block;font-size:11px;letter-spacing:1.6px;color:#6f7b93;text-transform:uppercase;margin-bottom:4px}
.pin{font:700 28px/1 "JetBrains Mono",Consolas,monospace;letter-spacing:4px}
.btn{display:inline-flex;align-items:center;gap:9px;background:#2f6eff;color:#fff;text-decoration:none;font-weight:700;padding:13px 22px;border-radius:12px;box-shadow:0 10px 30px -8px rgba(47,110,255,.7);border:0;cursor:pointer;font-size:15px}
.btn:hover{background:#3d7bff}.btn:focus-visible{outline:2px solid #9cc0ff;outline-offset:3px}
.btn svg{width:18px;height:18px}.note{font-size:12.5px;color:#6f7b93;margin-top:10px}
.steps{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}
.step{background:rgba(12,16,26,.9);border:1px solid rgba(120,160,255,.1);border-radius:14px;padding:16px}
.step i{display:inline-grid;place-items:center;width:26px;height:26px;border-radius:8px;background:rgba(47,110,255,.15);color:#8fb6ff;font-style:normal;font-weight:700;font-size:13px}
.step b{display:block;margin:10px 0 4px}.step p{margin:0;color:#8f9bb3;font-size:13px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:12px}.two h3{margin:0 0 10px;font-size:15px;display:flex;gap:8px;align-items:center}
.two ul{margin:0;padding-left:18px;color:#aeb8cc;font-size:13.5px}.two li{margin:5px 0}
.ok h3{color:#7fe0b0}.no h3{color:#ff8b9a}
.faq{margin-top:12px}.faq b{display:block;margin-bottom:2px}.faq p{margin:0 0 10px;color:#8f9bb3;font-size:13.5px}
@media(max-width:760px){.steps{grid-template-columns:1fr 1fr}.two{grid-template-columns:1fr}h1{font-size:32px}}
</style></head><body><div class="wrap">
<div class="top"><span class="brand"><img src="/assets/hero-icon.png" alt="">HeRo Shield</span></div>
<div class="card">
  <div class="req"><span>PC check requested by <b>${escH(requester || 'server staff')}</b></span><span class="chip">Consent required</span></div>
  <h1>System Check</h1>
  <p class="sub">Read what the scanner does, then download it and type your PIN.</p>
  <div class="pinrow"><div><small>Your scan PIN</small><div class="pin">${escH(pin)}</div></div>
    <a class="btn" href="/dl/${escH(pin)}?get=1" download><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12m0 0-5-5m5 5 5-5M4 21h16"/></svg>Download scanner</a></div>
  <div class="note">Windows 10 or 11. The scanner is the same file for every player.</div>
</div>
<div class="steps">
  <div class="step"><i>1</i><b>Download</b><p>Use the button above to get the scanner.</p></div>
  <div class="step"><i>2</i><b>Run as administrator</b><p>Right-click the file and choose Run as administrator, so it can read Windows history.</p></div>
  <div class="step"><i>3</i><b>Read and press Start</b><p>Type your PIN, read the consent text and press Start scan. You can close it instead and nothing is read.</p></div>
  <div class="step"><i>4</i><b>Wait for 100%</b><p>Keep it open until it says the report was sent. Staff see the result right away.</p></div>
</div>
<div class="two">
  <div class="card ok"><h3>What the scanner reads</h3><ul>
    <li>Programs that are running and that ran before (Prefetch, BAM, AmCache, Program Compatibility Assistant)</li>
    <li>Files created, renamed or deleted recently (NTFS change journal, recycle bin)</li>
    <li>Names, hashes and code of program files, to match known cheats</li>
    <li>USB drives, devices, drivers, services, startup entries and scheduled tasks</li>
    <li>Windows Defender history, exclusions and event-log clears</li>
    <li>Game files and mods, and the Discord servers in the Discord cache</li>
    <li>Signs that traces were cleaned or hidden before the check</li>
  </ul></div>
  <div class="card no"><h3>What it never reads</h3><ul>
    <li>Passwords, Discord or Steam login tokens and browser cookies</li>
    <li>Your messages and the content of your documents</li>
    <li>Screenshots or screen recording</li>
    <li>Browser searches and downloads, unless you tick the box in the scanner</li>
  </ul>
  <p class="note">The staff report includes your Discord ID and IP address, as the scanner tells you before you press Start.</p></div>
</div>
<div class="card faq" style="margin-top:12px">
  <b>Windows shows a warning when I open it</b><p>SmartScreen warns about new programs that few people have run yet. Choose More info, then Run anyway, or ask staff first if you are unsure.</p>
  <b>The scan stopped or I closed it</b><p>Ask staff for a new link. Each PIN works for one scan.</p>
</div>
</div></body></html>`);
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

  let size;
  try { size = await getExe(); } catch (e) {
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
