import crypto from 'node:crypto';
import { sb, enc, httpError, isAdmin } from './_lib.js';
export const active = row => !!row && !row.revoked && (!row.expires_at || Date.parse(row.expires_at)>Date.now());
const FIELDS='id,enterprise,enterprise_name,seats,expires_at,revoked';
/** Activates a license for a person. The time starts here. Returns { status, expires_at }. */
export async function redeem(hash,id) {
 try {
  const r=await sb('rpc/hs_redeem_license',{method:'POST',body:{p_hash:hash,p_discord:id}});
  return Array.isArray(r)?r[0]:r;
 } catch(e) {
  if(!/hs_redeem_license|PGRST202/.test(e.message))throw e;
  // before LICENSE-ACTIVATION-V31.sql: the older function, one answer for every refusal
  try { await sb('rpc/hs_claim_account_license',{method:'POST',body:{p_hash:hash,p_discord:id}});return {status:'ok'}; }
  catch(old){ if(/unavailable|claimed|recipient|licensed/i.test(old.message))return {status:'refused'};throw old; }
 }
}
// An enterprise is made for one Discord ID, and the person proved that ID by signing in with Discord.
// So it opens by itself at the first sign-in: no key to type. Personal licenses still ask for the key.
async function openIssuedEnterprise(id) {
 const rows=await sb(`hs_account_licenses?discord_user_id=eq.${enc(id)}&claimed_discord=is.null&redeemed_at=is.null&enterprise=eq.true&revoked=eq.false&select=license_key,${FIELDS}&order=created_at.desc&limit=5`);
 if(!rows?.length)return null;
 try { const r=await redeem(rows[0].license_key,id); if(r?.status!=='ok')console.error('Enterprise not opened for',id,r?.status); }
 catch(e) { console.error('Enterprise not opened for',id,e.message); }   // or another request of the same page just did it
 const now=(await sb(`hs_account_licenses?claimed_discord=eq.${enc(id)}&select=${FIELDS}&limit=1`))?.[0];
 return active(now)?{...now,plan:now.enterprise?'enterprise':'personal',role:'owner'}:null;
}
// The site owner (ADMIN_DISCORD_IDS in Render) always has a lifetime enterprise. It is made here when it
// is missing, for example after a new database, so he is never asked for a license on his own site.
async function ownerEnterprise(id) {
 const mine=()=>sb(`hs_account_licenses?claimed_discord=eq.${enc(id)}&select=${FIELDS}&limit=1`);
 try {
  // an ended license of his keeps the only place he has, so it is released first
  await sb(`hs_account_licenses?claimed_discord=eq.${enc(id)}`,{method:'PATCH',body:{claimed_discord:null},prefer:'return=minimal'});
  await sb('hs_account_licenses',{method:'POST',prefer:'return=minimal',body:{license_key:crypto.randomBytes(32).toString('hex'),discord_user_id:id,claimed_discord:id,redeemed_at:new Date().toISOString(),duration_unit:'lifetime',expires_at:null,enterprise:true,seats:OWNER_SEATS,revoked:false}});
 } catch(e) { console.error('Owner license:',e.message); }   // or another request made it a moment ago
 const row=(await mine())?.[0];
 return active(row)?{...row,plan:row.enterprise?'enterprise':'personal',role:'owner'}:null;
}
const OWNER_SEATS=50;
/** Was this person in an enterprise that is over? Used to say why the dashboard is closed. */
export async function endedEnterprise(id) {
 const [member,own]=await Promise.all([
  sb(`hs_account_license_members?discord_id=eq.${enc(id)}&select=license_id&limit=1`),
  sb(`hs_account_licenses?claimed_discord=eq.${enc(id)}&enterprise=eq.true&select=id&limit=1`)]);
 return member?.length?'member':own?.length?'owner':null;
}
// The members have no end date of their own: they are in only while the owner's license is active.
export async function accountLicense(user) {
 if (!user || !/^\d{17,20}$/.test(String(user.id))) return null;
 const id=String(user.id);
 const mine=await sb(`hs_account_licenses?claimed_discord=eq.${enc(id)}&select=id,enterprise,enterprise_name,seats,expires_at,revoked&limit=1`);
 if(active(mine?.[0]))return {...mine[0],plan:mine[0].enterprise?'enterprise':'personal',role:'owner'};
 const given=await openIssuedEnterprise(id);
 if(given)return given;
 if(isAdmin(user))return ownerEnterprise(id);
 const members=await sb(`hs_account_license_members?discord_id=eq.${enc(id)}&select=license_id`);
 for(const m of members||[]){
  const rows=await sb(`hs_account_licenses?id=eq.${enc(m.license_id)}&select=id,enterprise,enterprise_name,seats,expires_at,revoked`);
  if(active(rows?.[0])&&rows[0].enterprise)return {...rows[0],plan:'enterprise',role:'member'};
 }
 return null;
}
export async function requireLicense(user){
 const license=await accountLicense(user);
 if(!license)throw httpError(403,'An active license is required');
 return license;
}
