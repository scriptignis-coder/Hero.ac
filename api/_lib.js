
import crypto from 'node:crypto';

const env = (k) => {
  const v = process.env[k];
  if (!v) throw new Error(`Missing environment variable: ${k}`);
  return v;
};


// New Supabase keys (sb_secret_...) go in the apikey header only; the older service_role key goes in both.
const bearer = (key) => (key.startsWith('sb_') ? {} : { Authorization: `Bearer ${key}` });

export async function sb(path, { method = 'GET', body, prefer } = {}) {
  const key = env('SUPABASE_SERVICE_KEY').trim();
  const base = env('SUPABASE_URL').trim().replace(/\/+$/, '').replace(/\/rest\/v1$/, '');
  const headers = {
    apikey: key,
    ...bearer(key),
    'Content-Type': 'application/json',
  };
  if (prefer) headers.Prefer = prefer;

  let r;
  try {
    r = await fetch(`${base}/rest/v1/${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (e) {
    console.error('Supabase fetch failed:', e);
    throw httpError(502, 'Database unreachable: check SUPABASE_URL (https://xxxx.supabase.co)');
  }

  const text = await r.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!r.ok) {
    console.error('Supabase error', r.status, text);
    const msg = (data && (data.message || data.hint)) || String(text).slice(0, 150);
    let hint = '';
    if (r.status === 401 || r.status === 403 || /permission|JWT|Invalid API key/i.test(msg)) {
      hint = ' -> use the service_role key in SUPABASE_SERVICE_KEY';
    } else if (/does not exist|schema cache|relation/i.test(msg)) {
      hint = ' -> check the deployed API and database migration versions';
    }
    throw httpError(502, `Database error: ${msg}${hint}`);
  }
  return data;
}

export const enc = encodeURIComponent;

// ---------- Supabase Storage (bucket "proofs") ----------
const storageBase = () => env('SUPABASE_URL').trim().replace(/\/+$/, '').replace(/\/rest\/v1$/, '');

export function publicUrl(path) {
  return `${storageBase()}/storage/v1/object/public/proofs/${path}`;
}

export async function storageUpload(path, buffer, contentType = 'image/jpeg') {
  const key = env('SUPABASE_SERVICE_KEY').trim();
  const r = await fetch(`${storageBase()}/storage/v1/object/proofs/${path}`, {
    method: 'POST',
    headers: { apikey: key, ...bearer(key), 'Content-Type': contentType, 'x-upsert': 'true', 'Cache-Control': 'no-cache' },
    body: buffer,
  });
  if (!r.ok) {
    const text = await r.text();
    console.error('Storage error', r.status, text);
    throw httpError(502, `Storage error: ${text.slice(0, 120)} -> run supabase.sql (creates the "proofs" bucket)`);
  }
  return publicUrl(path);
}

export async function storageRemove(paths) {
  if (!paths.length) return;
  const key = env('SUPABASE_SERVICE_KEY').trim();
  await fetch(`${storageBase()}/storage/v1/object/proofs`, {
    method: 'DELETE',
    headers: { apikey: key, ...bearer(key), 'Content-Type': 'application/json' },
    body: JSON.stringify({ prefixes: paths }),
  }).catch(() => {});
}

export async function storageList(prefix) {
  const key = env('SUPABASE_SERVICE_KEY').trim();
  const r = await fetch(`${storageBase()}/storage/v1/object/list/proofs`, {
    method: 'POST',
    headers: { apikey: key, ...bearer(key), 'Content-Type': 'application/json' },
    body: JSON.stringify({ prefix, limit: 200, sortBy: { column: 'name', order: 'asc' } }),
  });
  if (!r.ok) return [];
  const rows = await r.json();
  return (rows || []).filter((o) => o.name && o.id).map((o) => o.name);
}


const COOKIE = 'hs_session';
const MAX_AGE = 60 * 60 * 24 * 30; // 30-day persistent sign-in; logout revokes browser cookie

const b64 = (s) => Buffer.from(s).toString('base64url');
const sign = (data) => crypto.createHmac('sha256', env('SESSION_SECRET')).update(data).digest('base64url');

export function setSession(res, user) {
  const payload = b64(JSON.stringify({ ...user, exp: Math.floor(Date.now() / 1000) + MAX_AGE }));
  const value = `${payload}.${sign(payload)}`;
  res.setHeader('Set-Cookie', `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${MAX_AGE}`);
}

export function clearSession(res) {
  res.setHeader('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
}

export function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}

export function getSession(req) {
  const raw = parseCookies(req)[COOKIE];
  if (!raw || !raw.includes('.')) return null;
  const [payload, sig] = raw.split('.');
  const expected = sign(payload);
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const user = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (!user.exp || user.exp < Date.now() / 1000) return null;
    return user;
  } catch {
    return null;
  }
}


export const send = (res, status, data) => res.status(status).json(data);

export function wrap(handler) {
  return async (req, res) => {
    try {
      await handler(req, res);
    } catch (e) {
      if (!e.expose) console.error(e);
      if (!res.headersSent) send(res, e.status || 500, {
        error: e.expose ? e.message : 'Server error',
        // carried through so the dashboard can show one explanation instead of an error toast
        ...(e.blacklisted ? { blacklisted: true, blacklistReason: e.blacklistReason || null } : {}),
      });
    }
  };
}

export function httpError(status, message) {
  const e = new Error(message);
  e.status = status;
  e.expose = true;
  return e;
}

export function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  return {};
}

// ---------- Auth ----------
export function requireUser(req) {
  const u = getSession(req);
  if (!u) throw httpError(401, 'Not logged in');
  return u;
}


// ---------- Permissions: HeRo Shield (anticheat) / HeRo Check (screenshare) ----------
// Set in Render → Environment (Discord user IDs, comma separated):
//   ADMIN_DISCORD_IDS = full access + the Access page
//   HEROSHIELD_IDS    = anticheat tabs
//   HEROCHECK_IDS     = screenshare / scan tabs
// You can ALSO tick people on the Access page (table user_access) — env OR page = access.
// Security: no configured permissions means no dashboard access (fail closed).
export const PERMS = ['heroshield', 'herocheck'];
const idList = (k) => String(process.env[k] || '').split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
const adminIds = () => [...new Set([...idList('ADMIN_DISCORD_IDS'), ...idList('ADMIN_IDS')])];
export const envIds = () => ({ admin: adminIds(), heroshield: idList('HEROSHIELD_IDS'), herocheck: [...new Set([...idList('HEROCHECK_IDS'), ...idList('HEROCHECK_DISCORD_IDS')])] });
export const isAdmin = (user) => !!user && adminIds().includes(String(user.id));

const accessCache = new Map(); // discord id -> { at, access }
export function clearAccessCache(id) { if (id) accessCache.delete(String(id)); else accessCache.clear(); }

export async function getAccess(user) {
  if (!user) return { heroshield: false, herocheck: false, admin: false };
  const id = String(user.id);
  if (isAdmin(user)) return { heroshield: true, herocheck: true, admin: true };
  // Database-granted staff can log in even when only the owner ID is configured.
  const hit = accessCache.get(id);
  if (hit && Date.now() - hit.at < 30000) return hit.access;
  const env = envIds();
  const access = { heroshield: env.heroshield.includes(id), herocheck: env.herocheck.includes(id), admin: false };
  {
    try {
      const rows = await sb(`user_access?discord_id=eq.${enc(id)}&select=heroshield,herocheck,admin,viewer,expires_at`).catch(() => sb(`user_access?discord_id=eq.${enc(id)}&select=heroshield,herocheck,admin,expires_at`));
      // a permission given for a limited time (1 hour, 2 days, 1 month…) stops by itself when it runs out
      const expired = rows && rows[0] && rows[0].expires_at && Date.parse(rows[0].expires_at) <= Date.now();
      if (rows && rows[0] && !expired) {
        access.heroshield = access.heroshield || !!rows[0].heroshield;
        access.herocheck = access.herocheck || !!rows[0].herocheck;
        access.admin = !!rows[0].admin;
        if (access.admin) { access.herocheck = true; access.heroshield = true; }
        // 👁️ Admin (test): sees every tab like an Admin, but cannot change anything (enforced in requireAccess)
        else if (rows[0].viewer) { access.viewer = true; access.admin = true; access.herocheck = true; access.heroshield = true; }
      }
    } catch (e) {
      console.error('user_access lookup failed (run supabase-access.sql):', e.message);
    }
  }
  // A paid license unlocks the scanner workspace, never staff/admin permissions.
  try {
    const { accountLicense } = await import('./_license.js');
    if (await accountLicense(user)) access.herocheck = true;
  } catch (e) { console.error('License lookup:', e.message); }
  accessCache.set(id, { at: Date.now(), access });
  return access;
}

// ---------- permission duration ----------
// unit: hour | day | week | month | year | lifetime  → ISO date, or null for lifetime
export const DURATION_UNITS = ['hour', 'day', 'week', 'month', 'year', 'lifetime'];
export function expiryFrom(amount, unit, from = new Date()) {
  unit = String(unit || 'lifetime').toLowerCase().replace(/s$/, '');
  if (unit === 'lifetime') return null;
  if (!DURATION_UNITS.includes(unit)) throw httpError(400, 'Unknown duration unit');
  const n = Math.floor(Number(amount));
  if (!Number.isFinite(n) || n < 1 || n > 1000) throw httpError(400, 'Duration must be between 1 and 1000');
  const d = new Date(from.getTime());
  if (unit === 'hour') d.setTime(d.getTime() + n * 3600e3);
  else if (unit === 'day') d.setTime(d.getTime() + n * 86400e3);
  else if (unit === 'week') d.setTime(d.getTime() + n * 7 * 86400e3);
  else if (unit === 'month') d.setMonth(d.getMonth() + n);
  else if (unit === 'year') d.setFullYear(d.getFullYear() + n);
  return d.toISOString();
}
export const durationText = (amount, unit) => {
  unit = String(unit || 'lifetime').toLowerCase().replace(/s$/, '');
  if (unit === 'lifetime') return 'lifetime';
  const n = Math.floor(Number(amount));
  return `${n} ${unit}${n === 1 ? '' : 's'}`;
};

// ---------- activity log (who gave which permission / created which license / PIN) ----------
// Never throws: a missing audit_logs table must not break the action itself.
export async function audit(actor, action, { target = null, targetName = null, detail = null } = {}) {
  try {
    await sb('audit_logs', {
      method: 'POST', prefer: 'return=minimal',
      body: {
        actor_discord: actor ? String(actor.id) : null, actor_name: actor ? str(actor.name || '', 80) || null : null,
        action: str(action, 60), target_discord: target ? String(target) : null, target_name: targetName ? str(targetName, 80) : null,
        detail: detail || null,
      },
    });
    return true;
  } catch (e) {
    console.error('audit log failed (run supabase-v19-permissions-logs.sql):', e.message);
    return false;
  }
}

// Logged in AND has the permission ('heroshield' | 'herocheck' | 'admin'), else 403.
export async function requireAccess(req, perm) {
  const user = requireUser(req);

  // A blacklisted account is stopped at the door, before any permission is considered.
  // The message says what happened and who to talk to: a block nobody can explain reads as
  // a bug, and the operator then spends their evening answering the same question.
  const { blacklistOf } = await import('./_abuse.js');
  const banned = await blacklistOf(user.id);
  if (banned) {
    const e = httpError(403, 'This account is blacklisted. ' + (banned.reason || '')
      + ' If you believe this is wrong, open a ticket — staff can lift it.');
    e.blacklisted = true;
    e.blacklistReason = banned.reason || null;
    throw e;
  }

  const access = await getAccess(user);
  if (access.viewer && !['GET', 'HEAD', 'OPTIONS'].includes(String(req.method || 'GET').toUpperCase()))
    throw httpError(403, 'View-only account (Admin test) — you can look, but not change anything');
  if (!access[perm]) {
    const label = perm === 'heroshield' ? 'HeRo Shield' : perm === 'herocheck' ? 'HeRo Check' : 'admin';
    throw httpError(403, `No ${label} access for this account`);
  }
  // A server-verified Admin or HeRoCheck role grants scanner/dashboard access
  // without requiring a paid_entitlements row. Normal paid clients still need
  // their own entitlement for paid-only routes; purchases never grant staff roles.
  if (perm === 'herocheck' || access.admin) return user;
  // Staff role (HeRo Shield) is only ever given by an Admin (Permission Manager / Staff team / Render env),
  // never by a purchase — so a granted Staff role does not need a paid plan either.
  if (perm === 'heroshield' && access.heroshield) return user;
  if (perm !== 'admin') {
    const { paidStatus } = await import('./_billing.js');
    const paid = await paidStatus(String(user.id));
    if (!paid.active) {
      const staff = await sb(`staff?discord_id=eq.${enc(String(user.id))}&select=id&limit=1`);
      if (!staff?.length) throw httpError(402, 'Paid plan required or expired');
    }
  }
  return user;
}

export async function requireLicense(req) {
  const license = String(req.headers['x-license'] || '').trim();
  if (!license) throw httpError(401, 'Missing license');
  const rows = await sb(`servers?license=eq.${enc(license)}&select=id,name`);
  if (!rows || !rows.length) throw httpError(401, 'Invalid license');
  const server = rows[0];
  // update last_seen (no wait)
  sb(`servers?id=eq.${server.id}`, { method: 'PATCH', body: { last_seen: new Date().toISOString() } }).catch(() => {});
  return server;
}


export async function requireOwnedServer(user, serverId) {
  if (!serverId || !/^[0-9a-f-]{36}$/i.test(serverId)) throw httpError(400, 'Invalid server');
  const rows = await sb(`servers?id=eq.${enc(serverId)}&owner_discord=eq.${enc(user.id)}&select=*`);
  if (!rows || !rows.length) throw httpError(404, 'Server not found');
  return rows[0];
}

export function newLicense() {
  const part = () => crypto.randomBytes(3).toString('hex').toUpperCase();
  return `HS-${part()}-${part()}-${part()}-${part()}`;
}

export const str = (v, max = 200) => String(v ?? '').slice(0, max);

// Discord server names that look like a cheat shop / cheat community (used when a server is not in the watch-list yet)
export const CHEAT_NAME_RE = /\b(cheats?|cheating|hacks?|hacking|hacker|mod ?menus?|executors?|injectors?|spoofers?|hwid|aimbot|triggerbot|silent ?aim|bypass|undetected|eulen|red ?engine|skript(?:\.gg)?|hx ?software|tz ?project|lumia|macho|susano|lynx ?menu|desudo|brutan|kiddions?|cherax|2take1|stand ?menu|ozark|phaze|gosth|keyser|nightfall|hammafia|lua ?(?:menu|executor)|fivem ?(?:menu|mods? ?menu))\b/i;
