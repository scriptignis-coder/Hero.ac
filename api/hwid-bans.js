// HWID bans API.
//   GET    /api/hwid-bans                 → active bans for the staff's licenses
//   POST   /api/hwid-bans {pin, reason}   → ban the hardware of the scan behind that PIN
//   POST   /api/hwid-bans {idents,reason} → ban an explicit identifier set
//   DELETE /api/hwid-bans {id}            → lift a ban
import { wrap, send, requireAccess, getAccess, readBody, sb, enc, str, httpError, audit } from './_lib.js';
import { scannerLicensesFor } from './_scanner-account.js';
import { idsFromReport } from './_pchistory.js';

export default wrap(async (req, res) => {
  const user = await requireAccess(req, 'herocheck');
  const owner = String(user.id);
  const access = await getAccess(user);
  const { licenses, account } = await scannerLicensesFor(user);
  const staff = !!(access.admin || access.heroshield);
  const permitted = (account || staff) ? (licenses || []).filter((l) => !l.revoked_at) : [];
  const owned = new Map(permitted.map((l) => [l.id, l]));
  const ids = [...owned.keys()];

  if (req.method === 'GET') {
    if (!ids.length) return send(res, 200, { bans: [] });
    const rows = await sb(`hwid_bans?license_id=in.(${ids.map(enc).join(',')})&active=is.true`
      + `&order=created_at.desc&limit=500&select=id,license_id,reason,player_discord,player_name,created_by,created_at`)
      .catch(() => []);
    return send(res, 200, { bans: rows || [] });
  }

  if (req.method === 'POST') {
    const b = readBody(req);
    const reason = str(b.reason, 200) || null;
    let idents = null, licenseId = null, playerDiscord = null, playerName = null;

    if (b.pin) {
      const pin = str(b.pin, 12).toUpperCase().replace(/[^A-Z0-9]/g, '');
      const rows = await sb(`scan_pins?pin=eq.${enc(pin)}&license_id=in.(${ids.map(enc).join(',')})&select=license_id,report,player&limit=1`);
      const row = rows && rows[0];
      if (!row) throw httpError(404, 'No scan with that PIN on your licenses');
      idents = idsFromReport(row.report || {});
      licenseId = row.license_id;
      playerDiscord = (row.report && (row.report.DiscordId || row.report.discordId)) || null;
      playerName = str(row.player, 80) || null;
    } else if (Array.isArray(b.idents)) {
      idents = b.idents.map((x) => str(x, 120)).filter(Boolean).slice(0, 16);
      licenseId = ids.includes(b.license_id) ? b.license_id : ids[0];
    }
    if (!idents || idents.length < 2) throw httpError(400, 'This scan does not carry enough hardware identifiers to ban (need at least two).');
    if (!owned.has(licenseId)) throw httpError(403, 'Not your license');

    const created = await sb('hwid_bans', {
      method: 'POST', prefer: 'return=representation',
      body: {
        license_id: licenseId, idents, reason,
        player_discord: playerDiscord ? String(playerDiscord).slice(0, 32) : null,
        player_name: playerName, created_by: owner,
      },
    });
    await audit(user, 'hwid.ban', { target: owner, targetName: user.name, detail: { idents: idents.length, reason } });
    return send(res, 200, { ok: true, ban: created && created[0] });
  }

  if (req.method === 'DELETE') {
    const b = readBody(req);
    const id = str(b.id, 64);
    if (!id) throw httpError(400, 'id required');
    const rows = await sb(`hwid_bans?id=eq.${enc(id)}&license_id=in.(${ids.map(enc).join(',')})&select=id&limit=1`);
    if (!rows || !rows[0]) throw httpError(404, 'Ban not found on your licenses');
    await sb(`hwid_bans?id=eq.${enc(id)}`, { method: 'PATCH', prefer: 'return=minimal', body: { active: false } });
    await audit(user, 'hwid.unban', { target: owner, targetName: user.name, detail: { id } });
    return send(res, 200, { ok: true });
  }

  throw httpError(405, 'Method not allowed');
});
