// HWID-changed spoofer check.
//
// A HWID spoofer rewrites the hardware serials a server bans by (disk, motherboard, BIOS, UUID).
// The tell: on the SAME Windows install (same Machine GUID), the real hardware serials never change
// — a different disk/board serial on the same Windows means a spoofer rewrote them.
//
// So we compare this scan to earlier scans of the SAME player (Discord ID). If an earlier scan has
// the same Machine GUID but different hardware serials, the hardware was spoofed between the two.
import { sb, enc } from './_lib.js';

const N = (v) => String(v ?? '').trim().toLowerCase().replace(/\s+/g, '');
const JUNK = /^(tobefilledbyoem|defaultstring|systemserialnumber|none|null|unknown|na|0+|f+|serial|oem|default|notspecified|x+)$/i;
const clean = (v) => { const s = N(v); const bare = s.replace(/[-:{}._/]/g, ''); return (!s || s.length < 4 || JUNK.test(bare)) ? '' : s; };
const disks = (v) => String(v ?? '').split(/[,;|]+/).map(clean).filter(Boolean).sort().join('|');

export async function checkHwidChange(report, licenseIds) {
  const S = (report && (report.System || report.system)) || {};
  const did = String((report && (report.DiscordId || report.discordId)) || '').trim();
  if (!/^\d{15,22}$/.test(did) || !Array.isArray(licenseIds) || !licenseIds.length) return null;
  const guid = clean(S.MachineGuid);
  if (!guid) return null;                          // need the same-Windows anchor

  let rows;
  try {
    rows = await sb(`scan_pins?license_id=in.(${licenseIds.map(enc).join(',')})&used=is.true`
      + `&report->>DiscordId=eq.${enc(did)}&order=finished_at.desc&limit=8`
      + `&select=at:finished_at,guid:report->System->>MachineGuid,disk:report->System->>DiskSerials,`
      + `bios:report->System->>BiosSerial,uuid:report->System->>Uuid,hwid:report->System->>Hwid`);
  } catch { return null; }

  for (const r of rows || []) {
    if (!r || clean(r.guid) !== guid) continue;    // only compare within the same Windows install
    const changed = [];
    if (disks(r.disk) && disks(S.DiskSerials) && disks(r.disk) !== disks(S.DiskSerials)) changed.push('disk serials');
    if (clean(r.bios) && clean(S.BiosSerial) && clean(r.bios) !== clean(S.BiosSerial)) changed.push('motherboard serial');
    if (clean(r.uuid) && clean(S.Uuid) && clean(r.uuid) !== clean(S.Uuid)) changed.push('motherboard UUID');
    if (clean(r.hwid) && clean(S.Hwid) && clean(r.hwid) !== clean(S.Hwid)) changed.push('BIOS serial');
    if (changed.length) return { when: r.at || null, changed: [...new Set(changed)] };
  }
  return null;
}
