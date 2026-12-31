// HWID ban database.
//
// The scanner reads five things that identify a machine itself (HWID, Windows machine GUID,
// motherboard UUID, BIOS serial, disk serials). They survive signing out of Discord and changing
// name. Staff can ban a machine by those identifiers, so a banned cheater who comes back on a new
// Discord account — or a new server that shares the ban list — is caught by the hardware.
//
// A ban stores the whole set of identifiers. A later scan matches a ban only when at least two of
// them overlap, the same rule _ownpc.js uses: one shared value can be a coincidence (two PCs from
// one batch with the same junk BIOS string), two is the machine.
import { sb, enc } from './_lib.js';
import { idsFromReport } from './_pchistory.js';

export const MIN_OVERLAP = 2;

/** The strongest matching active ban for this report across the given licenses, or null. */
export async function checkHwidBan(report, licenseIds) {
  const ids = idsFromReport(report);
  if (!ids.length || !Array.isArray(licenseIds) || !licenseIds.length) return null;
  let rows;
  try {
    rows = await sb(`hwid_bans?license_id=in.(${licenseIds.map(enc).join(',')})&active=is.true`
      + `&select=id,idents,reason,player_discord,player_name,created_at&limit=1000`);
  } catch { return null; }   // before the migration: no bans, nothing breaks
  const mine = new Set(ids);
  let best = null;
  for (const b of rows || []) {
    const overlap = (b.idents || []).filter((x) => mine.has(x)).length;
    if (overlap >= MIN_OVERLAP && (!best || overlap > best.matched)) {
      best = {
        id: b.id, reason: b.reason || null, when: b.created_at,
        player: b.player_discord || null, playerName: b.player_name || null, matched: overlap,
      };
    }
  }
  return best;
}

export { idsFromReport };
