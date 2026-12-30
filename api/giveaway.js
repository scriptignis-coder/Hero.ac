// v47 - the giveaway on the home page. GET: the current giveaway (public). POST: enter it (Discord login).
// The Discord bot creates the giveaway and draws the winners (see bot-giveaway.js). Entries made here
// and in Discord are the same list.
import { wrap, send, sb, enc, httpError, getSession, str } from './_lib.js';

const SHOW_ENDED_FOR = 3 * 864e5;   // an ended giveaway stays on the page 3 days, with its winners

async function current() {
  const live = await sb(`giveaways?ended=eq.false&select=*&order=ends_at.asc&limit=1`);
  if (live?.length) return live[0];
  const since = new Date(Date.now() - SHOW_ENDED_FOR).toISOString();
  const done = await sb(`giveaways?ended=eq.true&updated_at=gte.${enc(since)}&select=*&order=updated_at.desc&limit=1`);
  return done?.[0] || null;
}

export default wrap(async (req, res) => {
  const user = getSession(req);
  const discordUser = user && /^\d{17,20}$/.test(String(user.id)) ? user : null;

  if (req.method === 'GET') {
    let g;
    try { g = await current(); } catch { return send(res, 200, { giveaway: null }); }   // tables not made yet
    if (!g) return send(res, 200, { giveaway: null, signedIn: !!discordUser });
    const entries = (await sb(`giveaway_entries?giveaway_id=eq.${enc(g.id)}&select=discord_id,name,avatar`)) || [];
    const byId = new Map(entries.map((e) => [e.discord_id, e]));
    const winners = (Array.isArray(g.winner_ids) ? g.winner_ids : []).map((id) => ({ name: byId.get(id)?.name || 'Winner', avatar: byId.get(id)?.avatar || null }));
    return send(res, 200, {
      signedIn: !!discordUser,
      giveaway: {
        id: g.id, prize: g.prize, winners: g.winners, ends_at: g.ends_at, ended: !!g.ended || Date.parse(g.ends_at) <= Date.now(),
        drawn: !!g.ended, banner: g.banner || null, entries: entries.length, entered: !!(discordUser && byId.has(String(discordUser.id))),
        min_invites: g.min_invites || 0, min_account_days: g.min_account_days || 0, winner_list: g.ended ? winners : [],
      },
    });
  }

  if (req.method === 'POST') {
    if (!discordUser) throw httpError(401, 'Sign in with Discord to enter');
    const g = await current();
    if (!g || g.ended || Date.parse(g.ends_at) <= Date.now()) throw httpError(400, 'This giveaway has ended');
    await sb('giveaway_entries', {
      method: 'POST', prefer: 'resolution=ignore-duplicates,return=minimal',
      body: { giveaway_id: g.id, discord_id: String(discordUser.id), source: 'site', name: str(discordUser.display_name || discordUser.name || discordUser.username, 80), avatar: str(discordUser.avatar || '', 300) || null },
    });
    const n = (await sb(`giveaway_entries?giveaway_id=eq.${enc(g.id)}&select=discord_id`)) || [];
    return send(res, 200, { ok: true, entries: n.length, entered: true });
  }
  throw httpError(405, 'Method not allowed');
});
