import { lookupScans, lookupBans } from './_pchistory.js';
import crypto from 'node:crypto';
import { wrap, send, requireAccess, getAccess, readBody, sb, enc, str, httpError, audit } from './_lib.js';
import { GAMES, gameOf } from './_games.js';
import { scannerLicensesFor } from './_scanner-account.js';

const ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const newPin = () => Array.from({ length: 8 }, () => ALPHA[crypto.randomInt(ALPHA.length)]).join('');

const RESULT_MAP = {
  clean: 'clean',
  suspected: 'suspicious',
  cheater: 'cheating',
};

// No daily PIN quota. Authorization is still checked on every request.
// An active account license is required for non-staff users; expired and
// revoked licenses cannot generate or retrieve new scan PINs.
async function quotaFor() { return { unlimited: true }; }

export default wrap(async (req, res) => {
  const user = await requireAccess(req, 'herocheck');
  const owner = String(user.id);
  const access = await getAccess(user);
  const { licenses, account } = await scannerLicensesFor(user);
  const staff = !!(access.admin || access.heroshield);
  const permitted = (account || staff) ? (licenses || []).filter(l => !l.revoked_at) : [];
  const owned = new Map(permitted.map(l => [l.id, l]));

  if (req.method === 'GET') {
    const ids = [...owned.keys()];
    // one PIN with its full report (opened when staff click View) — the list below never sends reports
    if (req.query.pin) {
      const one = String(req.query.pin).trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
      if (!one || !ids.length) throw httpError(404, 'PIN not found');
      const rows = await sb(`scan_pins?pin=eq.${enc(one)}&license_id=in.(${ids.map(enc).join(',')})&select=*&limit=1`);
      if (!rows?.length) throw httpError(404, 'PIN not found');
      // player history is read again when the report is opened, so a ban or a scan made AFTER this scan shows too
      const row = rows[0];
      if (row.report && typeof row.report === 'object') {
        const [h, b] = await Promise.all([
          lookupScans(row.report, row.license_id, row.id).catch(() => null),
          lookupBans(row.report).catch(() => null),
        ]);
        row.report = { ...row.report, ...(h ? { PcHistory: h } : {}), ...(b ? { BanHistory: b } : {}) };
        // v39 - the Discord tab shows only cheat servers: the ones on the cheat lists, or with a cheat name
        try {
          const { cheatServersIn, knownCheatServers } = await import('./_discord-summary.js');
          const lic = owned.get(row.license_id) || {};
          const known = await knownCheatServers(lic.owner_discord || owner);
          row.report.CheatServers = cheatServersIn(row.report, row.discord_check, known);
        } catch (e) { console.error('Cheat servers:', e.message); }
      }
      return send(res, 200, { pin: { ...row, scanner_licenses: { label: owned.get(row.license_id)?.label || 'Scanner' } } });
    }
    const quota = await quotaFor(user, access, ids);
    if (!ids.length) return send(res, 200, { pins: [], licenses: [], quota });
    // light list: no report (a report can be several MB — sending 200 of them made the PIN tab slow)
    const base = `scan_pins?license_id=in.(${ids.map(enc).join(',')})&order=created_at.desc&limit=200&select=`;
    // v37: live progress and a small summary of the finished scan (name, Discord id, counts)
    const pins = await sb(base + 'id,pin,player,used,result,auto_verdict,manual_verdict,game,created_at,license_id,self_scan,started_at,beat_at,progress,step,summary')
      .catch(() => sb(base + 'id,pin,player,used,result,game,created_at,license_id,self_scan,started_at,beat_at,progress,step,summary'))
      .catch(() => sb(base + 'id,pin,player,used,result,game,created_at,license_id,self_scan,did:report->>DiscordId,dur:report->>DurationSeconds'))
      .catch(() => sb(base + 'id,pin,player,used,result,game,created_at,license_id,self_scan'))
      .catch(() => sb(base + 'id,pin,player,used,result,created_at,license_id'));   // before supabase-v30-games.sql
    return send(res, 200, { pins: (pins || []).map(p => ({ ...p, scanner_licenses: { label: owned.get(p.license_id)?.label || 'Scanner' } })), licenses: permitted, quota });
  }

  // Manual verdict override via POST /api/pins (when body contains manual_verdict)
  if (req.method === 'POST') {
    const b = readBody(req);
    if (b && Object.prototype.hasOwnProperty.call(b, 'manual_verdict')) {
      const ids = [...owned.keys()];
      if (!ids.length) throw httpError(403, 'Active account or scanner license required');
      const pin = String(b.pin || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
      const raw = b.manual_verdict === null || b.manual_verdict === undefined
        ? ''
        : String(b.manual_verdict).trim().toLowerCase();

      if (!pin) throw httpError(400, 'PIN is required');
      if (raw && !Object.prototype.hasOwnProperty.call(RESULT_MAP, raw)) {
        throw httpError(400, 'Invalid manual_verdict');
      }

      const rows = await sb(
        `scan_pins?pin=eq.${enc(pin)}&license_id=in.(${ids.map(enc).join(',')})&select=id,pin,license_id,result,auto_verdict,manual_verdict&limit=1`
      );
      if (!rows?.length) throw httpError(404, 'PIN not found');

      const current = rows[0];
      const autoVerdict = current.auto_verdict || current.result || 'clean';
      const manualVerdict = raw || null;
      const nextResult = manualVerdict ? RESULT_MAP[manualVerdict] : autoVerdict;

      const updatedRows = await sb(
        `scan_pins?id=eq.${enc(current.id)}&select=*`,
        {
          method: 'PATCH',
          body: {
            auto_verdict: autoVerdict,
            manual_verdict: manualVerdict,
            result: nextResult,
          },
          prefer: 'return=representation',
        }
      );

      const updated = updatedRows?.[0] || {
        ...current,
        auto_verdict: autoVerdict,
        manual_verdict: manualVerdict,
        result: nextResult,
      };

      await audit(user, 'pin.verdict', {
        target: owner,
        targetName: user.name,
        detail: { pin: current.pin, manual_verdict: manualVerdict, result: nextResult },
      });

      return send(res, 200, { pin: updated });
    }

    // Normal PIN creation
    try {
      const { sweepAbandoned } = await import('./_abuse.js');
      const hit = await sweepAbandoned({ ownerDiscord: user.id, licenseIds: [...owned.keys()] });
      if (hit) {
        const err = httpError(403, 'This account is blacklisted. ' + hit.reason
          + ' If you believe this is wrong, open a ticket — staff can lift it.');
        err.blacklisted = true; err.blacklistReason = hit.reason;
        throw err;
      }
    } catch (e) { if (e && e.status === 403) throw e; }

    const license = owned.get(String(b.license_id || ''));
    if (!license || license.revoked_at) throw httpError(403, 'Active account or scanner license required');
    const quota = await quotaFor(user, access, [...owned.keys()]);
    if (b.game !== undefined && !Object.prototype.hasOwnProperty.call(GAMES, String(b.game).toLowerCase())) throw httpError(400, 'Unknown game');
    const game = gameOf(b.game);
    const row = { license_id: license.id, pin: newPin(), player: str(b.player, 80) || null, game };
    let created;
    try { created = await sb('scan_pins', { method: 'POST', body: row, prefer: 'return=representation' }); }
    catch (e) {
      if (!/game/i.test(e.message)) throw e;
      // before supabase-v30-games.sql: FiveM PINs still work, other games need the column
      if (game !== 'fivem') throw httpError(500, 'Run supabase-v30-games.sql in Supabase first (adds games to scan PINs)');
      delete row.game; created = await sb('scan_pins', { method: 'POST', body: row, prefer: 'return=representation' });
    }
    await audit(user, 'pin.create', { target: owner, targetName: user.name, detail: { pin: created[0]?.pin, player: row.player, license: license.label, game: GAMES[game] } });
    return send(res, 201, { pin: created[0], quota });
  }

  if (req.method === 'DELETE') {
    const id = String(req.query.id || '');
    if (!/^[0-9a-f-]{36}$/i.test(id)) throw httpError(400, 'Invalid PIN ID');
    const rows = await sb(`scan_pins?id=eq.${enc(id)}&select=id,license_id,pin,used`);
    if (!rows?.length || !owned.has(rows[0].license_id)) throw httpError(404, 'PIN not found');
    // only a pending PIN can be deleted: a used PIN holds a report (proof)
    if (rows[0].used) throw httpError(409, 'This PIN was already used — its report is kept');
    await sb(`scan_pins?id=eq.${enc(id)}&license_id=eq.${enc(rows[0].license_id)}&used=eq.false`, { method: 'DELETE' });
    await audit(user, 'pin.delete', { target: owner, targetName: user.name, detail: { pin: rows[0].pin } });
    return send(res, 200, { ok: true });
  }

  throw httpError(405, 'Method not allowed');
});
