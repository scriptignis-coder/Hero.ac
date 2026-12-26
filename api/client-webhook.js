import {wrap,send,requireUser,readBody,httpError,sb,enc,audit} from './_lib.js';
import {sealHook,openHook,sendTestCard,validDiscordUrl,DEFAULTS} from './_client-webhook.js';

// The signed-in owner's own scan webhook. The address is never sent back to the browser.
export default wrap(async (req, res) => {
  const user = requireUser(req); const owner = String(user.id);
  const row = async () => (await sb(`hs_client_webhooks?owner_discord=eq.${enc(owner)}&select=url_encrypted,enabled,updated_at&limit=1`))?.[0] || null;
  const open = (r) => { try { return openHook(r.url_encrypted); } catch { return null; } };

  if (req.method === 'GET') {
    const r = await row(); const o = (r && open(r)) || DEFAULTS;
    return send(res, 200, { configured: !!r, enabled: !!r?.enabled, updatedAt: r?.updated_at || null, tagPlayer: o.tag, fullIp: o.ip });
  }
  if (req.method === 'DELETE') {
    await sb(`hs_client_webhooks?owner_discord=eq.${enc(owner)}`, { method: 'DELETE' });
    await audit(user, 'webhook.remove', { target: owner });
    return send(res, 200, { ok: true });
  }
  if (req.method !== 'POST') throw httpError(405, 'Method not allowed');

  const { url, enabled, tagPlayer, fullIp, test } = readBody(req);
  const old = await row();
  if (test) {
    if (!old) throw httpError(400, 'Save a webhook first');
    try { await sendTestCard(owner, old.url_encrypted); } catch (e) { throw httpError(502, `The test card was not delivered: ${e.message}`); }
    return send(res, 200, { ok: true });
  }
  const before = old ? open(old) : null;
  const address = url || before?.url;
  if (!validDiscordUrl(address)) throw httpError(400, 'Enter a valid Discord webhook URL');
  const opt = { tag: tagPlayer ?? before?.tag ?? DEFAULTS.tag, ip: fullIp ?? before?.ip ?? DEFAULTS.ip };
  await sb('hs_client_webhooks?on_conflict=owner_discord', { method: 'POST', prefer: 'resolution=merge-duplicates,return=minimal',
    body: { owner_discord: owner, url_encrypted: sealHook(address, opt), enabled: !!enabled } });
  await audit(user, 'webhook.update', { target: owner, detail: { enabled: !!enabled, tag: opt.tag, fullIp: opt.ip } });
  return send(res, 200, { ok: true });
});
