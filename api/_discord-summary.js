import { sb, enc, CHEAT_NAME_RE } from './_lib.js';
import { builtinCheatServers } from './_builtin-cheat-servers.js';
import { profile } from './discord-profiles.js';

/**
 * v86 - what one report says about Discord, for the result card: how many accounts, when each was
 * made, and the cheat servers with what is really known about each one:
 *
 *   now     the player connected Discord and is in it
 *   left    the player connected Discord and is not in it, but the Discord app here opened it before
 *   out     the same, but this PC only holds its number, picture or invite: left, or never joined
 *   opened  not connected. The Discord app opened it, which takes being in it at that time
 *   trace   not connected. Its number, picture or invite is on this PC, nothing more
 */
const isId = (v) => /^\d{17,20}$/.test(String(v || ''));
const list = (v) => (Array.isArray(v) ? v : []);
/** The date an account or server was made is part of its number. */
export const madeAt = (id) => Number((BigInt(id) >> 22n) + 1420070400000n);
const inviteCode = (u) => ((/(?:discord(?:app)?\.gg|invite)\/([A-Za-z0-9-]+)/i.exec(u || '') || [])[1] || '').toLowerCase();

export function cheatServersIn(report, check, known) {
  const byId = new Map(known.map((c) => [String(c.guild_id), c]));
  const byInvite = new Map(known.filter((c) => c.invite).map((c) => [inviteCode(c.invite), c]));
  // A check by ID only sees the servers our bot is in, so it says nothing about the others.
  const full = !!(check && check.user && check.source !== 'id');
  const now = new Map(list(check && check.guilds).map((g) => [String(g.id), g]));
  const out = new Map();
  const add = (id, x) => { const had = out.get(id); if (!had || had.rank < x.rank) out.set(id, { ...had, ...x, name: x.name || (had && had.name) || null }); };
  for (const [id, g] of now) if (byId.has(id) || CHEAT_NAME_RE.test(g.name || '')) add(id, { rank: 4, state: 'now', name: g.name, joined: g.joined || null, listed: byId.has(id) });
  for (const t of list(report.DiscordTraces)) {
    const c = byId.get(String(t.GuildId || '')) || byInvite.get(String(t.Invite || '').toLowerCase());
    const id = String(t.GuildId || (c && c.guild_id) || '');
    if (!isId(id) || now.has(id) || !(c || CHEAT_NAME_RE.test(t.Name || ''))) continue;
    add(id, { rank: t.Opened ? 2 : 1, state: full ? (t.Opened ? 'left' : 'out') : t.Opened ? 'opened' : 'trace', name: t.Name || (c && c.name), last: t.Opened || t.LastSeen || null, listed: !!c });
  }
  for (const id of list(report.DiscordIdsSeen).map(String)) {
    const c = byId.get(id); if (!c || now.has(id) || out.has(id)) continue;
    add(id, { rank: 1, state: full ? 'out' : 'trace', name: c.name, last: null, listed: true });
  }
  return [...out.entries()].map(([id, x]) => ({ id, ...x })).sort((a, b) => (b.listed - a.listed) || b.rank - a.rank);
}

/** The operator's own list and the ones every operator gets. */
export async function knownCheatServers(owner) {
  const [mine, builtin] = await Promise.all([
    owner ? sb(`cheat_servers?owner_discord=eq.${enc(owner)}&select=guild_id,name,invite`).catch(() => []) : [],
    builtinCheatServers().catch(() => []),
  ]);
  return [...(mine || []), ...(builtin || [])];
}

/** Best effort: anything that cannot be asked is left out, and the card is sent all the same. */
export async function discordSummary(report, check, owner) {
  const seen = new Map();
  for (const a of list(report.DiscordAccountsSeen)) { const id = String(a.Id || a.id || ''); if (isId(id)) seen.set(id, { id, current: !!(a.Current || (seen.get(id) || {}).current) }); }
  if (isId(report.DiscordId) && !seen.has(String(report.DiscordId))) seen.set(String(report.DiscordId), { id: String(report.DiscordId), current: true });
  let accounts = [...seen.values()].slice(0, 25);
  const token = (process.env.DISCORD_BOT_TOKEN || '').trim();
  if (token) {
    const who = await Promise.all(accounts.slice(0, 12).map((a) => profile(a.id, token).catch(() => null)));
    accounts = accounts.filter((a, i) => !(who[i] && who[i].bot));           // nobody signs in to a bot
  }
  return {
    accounts: accounts.map((a) => ({ ...a, made: madeAt(a.id) })).sort((a, b) => b.current - a.current || a.made - b.made),
    servers: cheatServersIn(report, check, await knownCheatServers(owner)),
    connected: !!(check && check.user && check.source !== 'id'),
    total: list(check && check.guilds).length,
  };
}
