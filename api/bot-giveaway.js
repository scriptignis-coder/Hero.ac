// v47 - the Discord bot keeps the website's copy of a giveaway up to date. Bot only:
// Authorization: Bearer HS_BOT_LICENSE_SECRET (the same secret as for licenses).
//   POST { action:'upsert', giveaway:{...}, banner?: 'data:image/...;base64,...' }
//   POST { action:'enter', id, discord_id, name, avatar }   POST { action:'leave', id, discord_id }
//   GET  ?id=<message id>  →  { entries: [{ discord_id, source }] }
import crypto from 'node:crypto';
import { wrap, send, sb, enc, httpError, str, storageUpload } from './_lib.js';

const okId = (v) => /^\d{15,22}$/.test(String(v || ''));
function bot(req) {
  const secret = process.env.HS_BOT_LICENSE_SECRET;
  if (!secret) throw httpError(503, 'HS_BOT_LICENSE_SECRET is not configured');
  const a = Buffer.from(String(req.headers.authorization || '')), b = Buffer.from(`Bearer ${secret}`);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw httpError(401, 'Unauthorized');
}

export default wrap(async (req, res) => {
  bot(req);
  if (req.method === 'GET') {
    const id = String(req.query.id || ''); if (!okId(id)) throw httpError(400, 'Bad id');
    const entries = (await sb(`giveaway_entries?giveaway_id=eq.${enc(id)}&select=discord_id,source`)) || [];
    return send(res, 200, { entries });
  }
  if (req.method !== 'POST') throw httpError(405, 'Method not allowed');
  const b = req.body || {};
  if (b.action === 'upsert') {
    const g = b.giveaway || {}; if (!okId(g.id)) throw httpError(400, 'Bad giveaway id');
    const row = {
      id: String(g.id), guild_id: str(g.guild_id, 30), channel_id: str(g.channel_id, 30), prize: str(g.prize, 200) || 'HeRo Shield license',
      winners: Math.max(1, Math.min(50, Number(g.winners) || 1)), ends_at: new Date(Number(g.ends_at) || Date.parse(g.ends_at) || Date.now()).toISOString(),
      ended: !!g.ended, winner_ids: (Array.isArray(g.winner_ids) ? g.winner_ids : []).filter(okId).slice(0, 50),
      min_invites: Math.max(0, Number(g.min_invites) || 0), min_account_days: Math.max(0, Number(g.min_account_days) || 0), host: str(g.host, 30), updated_at: new Date().toISOString(),
    };
    const m = /^data:image\/(png|jpeg|jpg|gif|webp);base64,(.+)$/i.exec(String(b.banner || ''));
    if (m) {
      const buf = Buffer.from(m[2], 'base64');
      if (buf.length <= 8 * 1024 * 1024) {
        const ext = /png/i.test(m[1]) ? 'png' : /gif/i.test(m[1]) ? 'gif' : /webp/i.test(m[1]) ? 'webp' : 'jpg';
        try { row.banner = `${await storageUpload(`giveaways/${row.id}.${ext}`, buf, `image/${ext === 'jpg' ? 'jpeg' : ext}`)}?t=${Date.now()}`; }
        catch (e) { console.error('[giveaway] banner not saved:', e.message); }   // the giveaway still goes on the site
      }
    }
    await sb('giveaways?on_conflict=id', { method: 'POST', prefer: 'resolution=merge-duplicates,return=minimal', body: row });
    return send(res, 200, { ok: true, banner: row.banner || null });
  }
  if (b.action === 'enter' || b.action === 'leave') {
    if (!okId(b.id) || !okId(b.discord_id)) throw httpError(400, 'Bad id');
    if (b.action === 'leave') await sb(`giveaway_entries?giveaway_id=eq.${enc(b.id)}&discord_id=eq.${enc(b.discord_id)}`, { method: 'DELETE', prefer: 'return=minimal' });
    else await sb('giveaway_entries', { method: 'POST', prefer: 'resolution=ignore-duplicates,return=minimal',
      body: { giveaway_id: String(b.id), discord_id: String(b.discord_id), source: 'discord', name: str(b.name, 80) || null, avatar: str(b.avatar, 300) || null } });
    return send(res, 200, { ok: true });
  }
  throw httpError(400, 'Unknown action');
});
