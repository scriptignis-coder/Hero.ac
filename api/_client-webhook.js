import crypto from 'node:crypto';
import {sb,enc} from './_lib.js';
function key(){const v=process.env.HS_WEBHOOK_ENCRYPTION_KEY||'';if(!/^[0-9a-f]{64}$/i.test(v))throw new Error('HS_WEBHOOK_ENCRYPTION_KEY must be 64 hex characters');return Buffer.from(v,'hex');}
export function encryptUrl(url){const iv=crypto.randomBytes(12);const c=crypto.createCipheriv('aes-256-gcm',key(),iv);const ct=Buffer.concat([c.update(url,'utf8'),c.final()]);return Buffer.concat([iv,c.getAuthTag(),ct]).toString('base64');}
export function decryptUrl(value){const b=Buffer.from(value,'base64');const d=crypto.createDecipheriv('aes-256-gcm',key(),b.subarray(0,12));d.setAuthTag(b.subarray(12,28));return Buffer.concat([d.update(b.subarray(28)),d.final()]).toString('utf8');}
export function validDiscordUrl(s){try{const u=new URL(s);return u.protocol==='https:'&&['discord.com','discordapp.com'].includes(u.hostname)&&/^\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_-]{40,}$/.test(u.pathname)&&!u.username&&!u.password&&!u.search&&!u.hash;}catch{return false;}}

/**
 * v84 - the choices saved with a webhook, kept inside the same encrypted value as its address so
 * no database change is needed. A value saved before v84 is the bare address: it reads as the
 * defaults below.
 *
 *   tag  mention the player who was scanned (on)
 *   ip   write the player's full IP address on the card (off: the last part is left out)
 */
export const DEFAULTS = { tag: true, ip: false };
export const sealHook = (url, o = {}) => encryptUrl(JSON.stringify({ url, tag: o.tag !== false, ip: o.ip === true }));
export function openHook(value) {
  const s = decryptUrl(value);
  if (!s.startsWith('{')) return { url: s, ...DEFAULTS };
  const o = JSON.parse(s);
  return { url: String(o.url || ''), tag: o.tag !== false, ip: o.ip === true };
}

const VERDICTS = {
  cheating:   { color: 0xf43f5e, title: 'Cheat found', line: 'Not clean' },
  suspicious: { color: 0xf59e0b, title: 'Suspicious',  line: 'Needs a check by staff' },
  clean:      { color: 0x3ecf8e, title: 'Clean',       line: 'Safe' },
};
const isId = (v) => /^\d{17,20}$/.test(String(v || ''));
/** Text from the player's PC, made safe to print inside a code span. */
const code = (v, max = 90) => {
  const s = String(v ?? '').replace(/[`\r\n\u0000-\u001f\u200b-\u200f\u202a-\u202e]+/g, ' ').trim();
  return '`' + (s.length > max ? s.slice(0, max - 1) + '…' : s || '-') + '`';
};
const field = (name, value, inline = false) => (value ? { name, value: String(value).slice(0, 1024), inline } : null);

/** 102.4 -> "1 min 42 s" */
export function duration(sec) {
  const n = Math.round(Number(sec) || 0);
  if (n <= 0) return '';
  const h = Math.floor(n / 3600), m = Math.floor((n % 3600) / 60), s = n % 60;
  return [h && `${h} h`, m && `${m} min`, (s || (!h && !m)) && `${s} s`].filter(Boolean).join(' ');
}

/** One line per file, the same file once, and a count of what did not fit. */
function fileList(items, max = 6) {
  const seen = new Map();
  for (const x of items || []) {
    const k = `${x.file}|${x.what}`.toLowerCase();
    if (x.file && !seen.has(k)) seen.set(k, x);
  }
  const all = [...seen.values()];
  const lines = [];
  let size = 0;
  for (const x of all.slice(0, max)) {
    const line = code(x.file, 60) + (x.what ? ` ${String(x.what).replace(/[`*_~|<>@[\]\r\n]+/g, ' ').trim().slice(0, 70)}` : '') + (x.deleted ? ' (deleted)' : '');
    if (size + line.length > 960) break;
    lines.push(line); size += line.length + 1;
  }
  if (all.length > lines.length) lines.push(`and ${all.length - lines.length} more in the report`);
  return { count: all.length, text: lines.join('\n') };
}

/** The accounts, with the day each was made. That day is part of the number, nobody has to be asked. */
function accountLines(info) {
  const day = (ms) => `<t:${Math.floor(ms / 1000)}:D>`;
  const all = info.accounts, lines = all.slice(0, 7).map((a) => `<@${a.id}> ${code(a.id)}\nMade ${day(a.made)}, <t:${Math.floor(a.made / 1000)}:R>${a.current ? '. **Signed in now**' : ''}`);
  if (all.length > lines.length) lines.push(`and ${all.length - lines.length} more in the report`);
  return lines.join('\n');
}
function serverLines(info) {
  const day = (s) => { const t = Date.parse(s); return t ? `<t:${Math.floor(t / 1000)}:D>` : ''; };
  const say = (s) => ({
    now: '**In it now**' + (s.joined ? `, joined ${day(s.joined)}` : ''),
    left: 'Left' + (s.last ? `, last seen ${day(s.last)}` : ''),
    out: 'Not in it now, known to this PC' + (s.last ? `, last ${day(s.last)}` : ''),
    opened: 'Was in it' + (s.last ? `, last opened ${day(s.last)}` : ''),
    trace: 'Known to this PC' + (s.last ? `, last ${day(s.last)}` : ''),
  })[s.state];
  const all = info.servers, lines = all.slice(0, 8).map((s) => `${code(s.name || s.id, 50)} ${say(s)}`);
  if (all.length > lines.length) lines.push(`and ${all.length - lines.length} more in the report`);
  return lines.join('\n');
}

/** The Discord message for one finished scan. */
export function buildScanMessage(p, opt = DEFAULTS) {
  const v = VERDICTS[p.verdict] || VERDICTS.suspicious;
  const player = isId(p.player) ? String(p.player) : '';
  const found = fileList(p.detected);
  const odd = fileList(p.suspicious);
  const others = (p.discord || []).filter((id) => isId(id) && String(id) !== player).slice(0, 4);
  const ip = opt.ip ? p.ip : p.ipMasked;
  const when = Math.floor((p.at || Date.now()) / 1000);

  const fields = [
    field('Player', player ? `<@${player}>\n${code(player)}` : 'No Discord account on this PC', true),
    field('Result', `**${v.title}**\n${v.line}`, true),
    field('PIN', code(p.pin || 'unknown'), true),
    field('Scan time', duration(p.seconds), true),
    field('Files checked', p.files ? Number(p.files).toLocaleString('en-US') : '', true),
    field('Finished', `<t:${when}:R>`, true),
    field('IP address', ip ? (opt.ip ? `||${ip}||` : code(ip)) : '', true),
    field('Country', p.country ? p.country + (p.vpn ? '\nVPN or proxy' : '') : '', true),
    field('PC', [p.pcName && code(p.pcName, 40), p.os].filter(Boolean).join('\n'), true),
    field(`Detected (${found.count})`, found.text || 'Nothing'),
    field(`Suspicious files (${odd.count})`, odd.text || 'Nothing'),
    p.evidenceRemoved ? field('Histories erased', `${p.cleaningSigns} of the places where Windows records programs were empty before this check.`) : null,
    p.discordInfo ? field(`Discord accounts on this PC (${p.discordInfo.accounts.length})`, accountLines(p.discordInfo))
      : field('Other Discord accounts on this PC', others.map((id) => `<@${id}> ${code(id)}`).join('\n')),
    p.discordInfo ? field(`Cheat Discord servers (${p.discordInfo.servers.length})`, serverLines(p.discordInfo) || 'None found') : null,
    field('Steam', (p.steam || []).slice(0, 4).map((x) => code(x, 60)).join('\n')),
  ].filter(Boolean);

  const embed = {
    author: { name: `HeRo Shield  |  ${p.gameName || 'PC check'}` },
    title: 'Open the full report', url: p.url,
    description: p.reason ? String(p.reason).slice(0, 300) : undefined,
    color: v.color, fields,
    timestamp: new Date(when * 1000).toISOString(),
    footer: { text: p.scanner ? `Scanner ${p.scanner}` : 'HeRo Shield' },
  };
  // Discord refuses a message whose embed is over 6000 characters.
  const size = () => embed.fields.reduce((n, f) => n + f.name.length + f.value.length, 700);
  while (size() > 5800) embed.fields.pop();

  // A mention only notifies from `content`, and only for the ids listed here: a file called
  // "@everyone.exe" can never ping anybody.
  const tag = opt.tag && player;
  return {
    username: 'HeRo Shield',
    content: `${tag ? `<@${player}> ` : ''}scan result: **${v.title}**`.replace(/^s/, 'S'),
    embeds: [embed],
    allowed_mentions: { parse: [], users: tag ? [player] : [] },
  };
}

async function post(url, message) {
  const r = await fetch(url, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify(message), signal: AbortSignal.timeout(6000),
  });
  if (!r.ok) throw new Error(`Discord answered ${r.status}`);
}

export async function sendScanWebhook(owner, payload) {
  try {
    const rows = await sb(`hs_client_webhooks?owner_discord=eq.${enc(owner)}&enabled=eq.true&select=url_encrypted&limit=1`);
    if (!rows?.length) return;
    const hook = openHook(rows[0].url_encrypted);
    if (validDiscordUrl(hook.url)) await post(hook.url, buildScanMessage(payload, hook));
  } catch (e) { console.error('Webhook delivery failed:', e.message); }
}

/** A card with made-up values, marked as a test, sent to the owner's own channel. */
export async function sendTestCard(owner, value) {
  const hook = openHook(value);
  if (!validDiscordUrl(hook.url)) throw new Error('The saved webhook address is not valid');
  const m = buildScanMessage({
    verdict: 'suspicious', player: owner, pin: 'TEST-CARD', gameName: 'FiveM', seconds: 102, files: 214003,
    ip: '203.0.113.24', ipMasked: '203.0.113.x', country: 'Example country', pcName: 'TEST-PC', os: 'Windows 11',
    reason: 'This is a test card. No PC was scanned.', url: BASE + '/dashboard',
    detected: [], suspicious: [{ file: 'example-loader.exe', what: 'Example entry' }],
  }, hook);
  m.content = 'Test card. ' + m.content;
  await post(hook.url, m);
}

export const BASE = String(process.env.PUBLIC_BASE_URL || 'https://heroshield.store').replace(/\/+$/, '');

/** Everything the card needs, read from a report. `ip` is used here and never stored. */
export function payloadOf(report, { pin, verdict, gameName, ip }) {
  const list = (v) => (Array.isArray(v) ? v : []);
  const base = (path) => String(path || '').split(/[\\/]/).pop();
  const dets = list(report.Detections || report.detections);
  const seen = list(report.DiscordAccountsSeen);
  const high = (d) => d.Severity === 2 || d.Severity === 'High';
  const det = (d) => ({ file: base(d.File) || base(d.Path), what: d.CheatName || d.Signature, deleted: !!d.Deleted });
  const names = new Set(dets.map((d) => String(d.Path || '').toLowerCase()).filter(Boolean));
  return {
    verdict, pin, gameName, ip, ipMasked: report.Net?.ip || null,
    player: [report.DiscordId, seen.find((x) => x.Current)?.Id].find(isId) || null,
    discord: seen.map((x) => x.Id || x.id),
    // Certain findings are "detected". A lead that staff should look at is "suspicious".
    detected: dets.filter(high).map(det),
    suspicious: [
      ...dets.filter((d) => !high(d)).map(det),
      ...list(report.Suspicious).filter((x) => !names.has(String(x.Path || '').toLowerCase())).map((x) => ({ file: base(x.Path), what: x.Kind })),
    ],
    seconds: report.DurationSeconds, files: report.FilesScanned,
    country: report.Net?.country || null, vpn: !!report.Net?.vpn,
    cleaningSigns: report.CleaningSigns || 0, evidenceRemoved: !!report.EvidenceRemoved,
    reason: report.VerdictReason || '', scanner: report.ScannerVersion || '',
    // the scanner writes "name — id" as one line of text
    steam: list(report.SteamAccounts).map((x) => (typeof x === 'string' ? x : [x.Name || x.name, x.Id || x.id].filter(Boolean).join(' - '))).filter(Boolean),
    pcName: report.System?.PcName || report.System?.MachineName || null, os: report.System?.Os || null,
    url: `${BASE}/dashboard#pin=${encodeURIComponent(pin)}`,
  };
}
