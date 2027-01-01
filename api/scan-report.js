import {sendScanWebhook,payloadOf} from './_client-webhook.js';
import { wrap, send, readBody, sb, enc, httpError } from './_lib.js';
import { pcHistory, lookupBans } from './_pchistory.js';
import { gameOf, GAMES } from './_games.js';

// Receives the finished scan report from the HeRo Scanner (no session — the
// player's PC posts it). Matches the PIN and stores the result on the row.

// Postgres jsonb refuses "\u0000" (and lone surrogates) — strings read from the
// registry / binaries often contain them. Clean every string, cap huge lists.
const BAD = /[\u0000\ud800-\udfff]/g;
function clean(v, depth = 0) {
  if (typeof v === 'string') return v.replace(BAD, '').slice(0, v.startsWith('data:image') ? 4_000_000 : 4000);
  if (Array.isArray(v)) return v.slice(0, 2000).map((x) => clean(x, depth + 1));
  if (v && typeof v === 'object' && depth < 8) {
    const o = {};
    for (const [k, x] of Object.entries(v)) o[k.replace(BAD, '')] = clean(x, depth + 1);
    return o;
  }
  return v;
}

// keep the stored row a sane size (screenshot + the most useful lists first)
function shrink(r) {
  const cap = { ExecutedPrograms: 400, AmcacheHistory: 300, BamHistory: 300, PcaHistory: 300, DataUsageHistory: 300, DnsHistory: 400, Mods: 400, Suspicious: 300, Commands: 300, RecentFiles: 150, EventLogEntries: 100,
    NetworkConnections: 150, ScheduledTasks: 150, LoadedDrivers: 200, StartupEntries: 150, ArtifactsCollected: 200 };
  for (const [k, n] of Object.entries(cap)) if (Array.isArray(r[k]) && JSON.stringify(r).length > 4_500_000) r[k] = r[k].slice(0, n);
  if (JSON.stringify(r).length > 6_000_000) delete r.ScreenshotJpegBase64;
  return r;
}

export default wrap(async (req, res) => {
  // the scanner checks the PIN BEFORE scanning:  GET /api/scan-report?pin=ABCD2345
  if (req.method === 'GET') {
    const pin = String(req.query.pin || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
    const rows = pin ? await sb(`scan_pins?pin=eq.${enc(pin)}&select=used,license_id,game,starts`)
      .catch(() => sb(`scan_pins?pin=eq.${enc(pin)}&select=used,license_id`)) : [];   // before supabase-v30-games.sql
    if (!rows || !rows.length) return send(res, 404, { error: 'unknown pin' });
    if (rows[0].used) return send(res, 410, { error: 'pin already used' });
    if (rows[0].license_id) {
      const licenses=await sb(`scanner_licenses?id=eq.${enc(rows[0].license_id)}&revoked_at=is.null&select=id,owner_discord`);
      if(!licenses?.length) return send(res,403,{error:'license revoked'});

      // Starting another scan is the moment the pattern shows: kill one, start the next. The
      // previous scans are settled here, and a blacklisted licence cannot start a scan at all.
      try {
        const { sweepAbandoned, blacklistOf } = await import('./_abuse.js');
        const owner = licenses[0].owner_discord;
        if (owner) {
          await sweepAbandoned({ ownerDiscord: owner, licenseIds: [rows[0].license_id] });
          const banned = await blacklistOf(owner);
          if (banned) return send(res, 403, { error: 'This licence is blacklisted. ' + (banned.reason || '') });
        }
      } catch { }
    }
    // The scanner asks this immediately before it starts, so this is the moment a scan
    // BEGINS. Stamping it here is what lets the site tell "finished" from "killed half way":
    // a PIN with a start and no report is a scan somebody stopped. Counting the starts also
    // shows a PIN that was run again and again, which one crash never looks like.
    try {
      await sb(`scan_pins?pin=eq.${enc(pin)}`, { method: 'PATCH', prefer: 'return=minimal', body: {
        started_at: new Date().toISOString(),
        starts: (Number(rows[0].starts) || 0) + 1,
      }});
    } catch { }                 // before MIGRATION-ABANDONED-SCANS-V36.sql: scans work as before

    return send(res, 200, { ok: true, game: gameOf(rows[0].game) });
  }
  if (req.method !== 'POST') throw httpError(405, 'POST only');
  const raw = readBody(req);
  if (!raw || typeof raw !== 'object' || !Object.keys(raw).length) throw httpError(400, 'empty or invalid report');
  const report = shrink(clean(raw));
  const pin = String(report.Pin || report.pin || '').trim().toUpperCase();
  if (!pin) throw httpError(400, 'missing pin');

  // used + license_id are needed for the two checks below (they were never read before, so used PINs could be re-sent)
  const rows = await sb(`scan_pins?pin=eq.${enc(pin)}&select=id,used,license_id,game,discord_check`)
    .catch(() => sb(`scan_pins?pin=eq.${enc(pin)}&select=id,used,license_id,game`))
    .catch(() => sb(`scan_pins?pin=eq.${enc(pin)}&select=id,used,license_id`));
  if (!rows || !rows.length) throw httpError(404, `unknown pin ${pin}`);

  if(rows[0].used) throw httpError(410,'pin already used');
  let selfScan = false, licenseOwner = null;
  if(rows[0].license_id){
    const licenses=await sb(`scanner_licenses?id=eq.${enc(rows[0].license_id)}&revoked_at=is.null&select=id,owner_discord`);
    if(!licenses?.length) throw httpError(403,'license revoked');

    // Did the licence holder scan their own PC?
    //
    // The scanner reads the Discord account signed in on the machine it checks. When that is
    // the same account the licence belongs to, nobody was screenshared - the owner pointed a
    // PIN at themselves.
    //
    // That is NOT blocked, and should not be: testing the scanner on your own PC is the first
    // thing any operator does, and it is their licence. But it is worth recording, because the
    // same move is how somebody maps the detection: run it on a PC with a cheat, read what
    // lights up, repeat. Marking it means the pattern is visible instead of invisible.
    const owner = licenseOwner = licenses[0].owner_discord;
    if (owner) {
      const onPc = report.DiscordId || report.discordId || null;
      const discordMatches = !!(onPc && String(owner) === String(onPc));

      // The hardware is checked first, because it is the half that survives signing out of
      // Discord. The Discord match is only how a machine gets ADDED to the known list the
      // first time; after that the machine answers for itself.
      const { isOwnPc, rememberOwnPc } = await import('./_ownpc.js');
      const machineKnown = await isOwnPc(owner, report);

      selfScan = discordMatches || machineKnown;
      if (discordMatches) await rememberOwnPc(owner, report);
    }
  }
  report.Game = gameOf(rows[0].game);   // the game comes from the PIN, not from the player's PC

  // v86 - a PC can hold tens of thousands of Discord numbers and only the first 2000 are stored. The
  // ones that are a cheat server are looked for in all of them first, so none is lost to that limit.
  try {
    const all = Array.isArray(raw.DiscordIdsSeen) ? raw.DiscordIdsSeen.slice(0, 60000).map(String) : [];
    if (all.length > 2000) {
      const { knownCheatServers } = await import('./_discord-summary.js');
      const known = new Set((await knownCheatServers(licenseOwner)).map((c) => String(c.guild_id)));
      const hit = all.filter((id) => known.has(id));
      if (hit.length) report.DiscordIdsSeen = [...new Set([...hit, ...(report.DiscordIdsSeen || [])])];
    }
  } catch (e) { console.error('Discord list:', e.message); }

  // v81 — the connection the report arrived on. The scanner posts from the player's own PC, so
  // this request is the one place his country is knowable. Best effort: a failure leaves the
  // country null and the dashboard shows Unknown rather than inventing one. The address itself
  // is stored only with its last part dropped (see _geo.js).
  try {
    const { geoOf } = await import('./_geo.js');
    report.Net = await geoOf(req);
  } catch { }

  const dets = report.Detections || report.detections || [];
  let verdict = report.Verdict || report.verdict
    || (dets.some((d) => d.Severity === 2 || d.Severity === 'High') ? 'cheating' : dets.length ? 'suspicious' : 'clean');

  // v4.33 — HWID ban database: this hardware was banned before (any account, any shared server).
  try {
    const { checkHwidBan } = await import('./_hwidbans.js');
    const hb = await checkHwidBan(report, [rows[0].license_id]);
    if (hb) { report.HwidBan = hb; verdict = 'cheating'; }
  } catch (e) { console.error('hwid ban check', e.message); }

  // v4.34 — HWID spoofer: hardware serials changed on the same Windows since a previous scan of this player.
  try {
    const { checkHwidChange } = await import('./_hwidchange.js');
    const ch = await checkHwidChange(report, [rows[0].license_id]);
    if (ch) {
      report.HwidChanged = ch;
      report.Detections = report.Detections || report.detections || [];
      report.Detections.unshift({
        Signature: 'HWID spoofer — hardware IDs changed since last scan',
        CheatName: 'Spoofer', Severity: 2, Method: 'Spoofer',
        When: ch.when ? 'changed since ' + String(ch.when).slice(0, 10) : 'changed since last scan',
        Features: ['Hardware IDs changed', ...ch.changed],
        Explain: 'On the same Windows install, these hardware IDs differ from a previous scan of this player: '
               + ch.changed.join(', ') + '. Real hardware does not change on one Windows install unless a spoofer rewrites it.',
      });
      verdict = 'cheating';
    }
  } catch (e) { console.error('hwid change check', e.message); }

  // v29: was this PC already checked (here or on another HeRo Shield server)?
  const hist = await pcHistory({ report, pinId: rows[0].id, licenseId: rows[0].license_id, verdict }).catch(() => null);
  if (hist) report.PcHistory = hist;
  // v35: FiveM bans of this player on HeRo Shield servers (Discord / Steam ID found on the PC)
  const bans = await lookupBans(report).catch(() => null);
  if (bans) report.BanHistory = bans;

  // self_scan is written on its own, so a database without the v36 column still saves the report
  // v37: a few numbers the scan list shows without loading the whole report
  const summary = (() => {
    try {
      const W = report.Warnings || report.warnings || [];
      const sev = (d) => (d.Severity === 2 || d.Severity === 'High') ? 2 : (d.Severity === 1 || d.Severity === 'Medium') ? 1 : 0;
      const ids = (report.DiscordAccountsSeen || []).map((a) => a && a.Id).filter(Boolean);
      return {
        high: dets.filter((d) => sev(d) === 2).length,
        det: dets.length,
        warn: W.length,
        bypass: W.filter((w) => /^(bypass|cleaning)$/i.test(w.Category || '')).length,
        dur: Math.round(Number(report.DurationSeconds) || 0),
        discord: report.DiscordId || ids[0] || null,
        steam: Array.isArray(report.SteamAccounts) && report.SteamAccounts[0] ? String(report.SteamAccounts[0]).slice(0, 80) : null,
        os: report.System && report.System.Os ? String(report.System.Os).slice(0, 60) : null,
        version: report.ScannerVersion || null,
      };
    } catch { return null; }
  })();
  try {
    await sb(`scan_pins?id=eq.${rows[0].id}&used=eq.false`, {
      method: 'PATCH', prefer: 'return=minimal',
      body: { used: true, result: verdict, report, self_scan: selfScan, summary, progress: 100, finished_at: new Date().toISOString() },
    });
  } catch {
   try {
    await sb(`scan_pins?id=eq.${rows[0].id}&used=eq.false`, {
      method: 'PATCH', prefer: 'return=minimal',
      body: { used: true, result: verdict, report, self_scan: selfScan },
    });
   } catch {
    await sb(`scan_pins?id=eq.${rows[0].id}&used=eq.false`, {
      method: 'PATCH',
      body: { used: true, result: verdict, report },
    });
   }
  }

  // Best-effort notification only; never block or invalidate the scanner report.
  if(rows[0].license_id){
    try {const owners=await sb(`scanner_licenses?id=eq.${enc(rows[0].license_id)}&select=owner_discord&limit=1`);
      if (owners?.[0]?.owner_discord) {
        // gameOf() returns the key ("fivem"); GAMES turns it into "FiveM". The full address goes
        // to the card only, and only when the owner switched it on: it is never stored.
        const { clientIp } = await import('./_geo.js');
        const discordInfo = await import('./_discord-summary.js')
          .then((m) => m.discordSummary(report, rows[0].discord_check, owners[0].owner_discord))
          .catch((e) => { console.error('Discord summary:', e.message); return null; });
        await sendScanWebhook(owners[0].owner_discord,
          { ...payloadOf(report, { pin, verdict, gameName: GAMES[gameOf(report.Game)], ip: clientIp(req) }), discordInfo });
      }
    }catch(e){console.error('Scan notification failed:',e.message);}
  }
  return send(res, 200, { ok: true });
});
