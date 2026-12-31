import crypto from 'node:crypto';
import {wrap,send,requireUser,readBody,httpError,sb,enc,clearAccessCache,audit} from './_lib.js';
import {accountLicense,endedEnterprise,redeem,requireLicense} from './_license.js';
export default wrap(async(req,res)=>{
 const user=requireUser(req);
 const discord=String(user.id||'');
 if(!/^\d{17,20}$/.test(discord))throw httpError(403,'Discord login required');
 if(req.method==='GET'){
  const license=await accountLicense(user);
  if(!license)return send(res,200,{license:null,members:[],ended:await endedEnterprise(discord).catch(()=>null)});
  clearAccessCache(discord);   // the page asks /api/me next, and it must see this license
  const members=license.role==='owner'&&license.enterprise?await sb(`hs_account_license_members?license_id=eq.${enc(license.id)}&select=discord_id,created_at`):[];
  return send(res,200,{license:{id:license.id,plan:license.plan,enterprise_name:license.enterprise?license.enterprise_name||null:null,seats:license.seats,expires_at:license.expires_at,role:license.role,key_masked:license.role==='owner'?'HS-••••••••••••••••••••••••••••••••':null},members:(members||[]).map(m=>({identity:m.discord_id,created_at:m.created_at}))});
 }
 if(req.method!=='POST')throw httpError(405,'Method not allowed');
 const {action,code}=readBody(req);
 let {identity}=readBody(req);
 if(action==='claim'){
  if(typeof code!=='string'||!/^HS-[A-F0-9]{32}$/.test(code))throw httpError(400,'Invalid activation code');
  const hash=crypto.createHash('sha256').update(code).digest('hex');
  const me=`${user.username||user.name||'this account'} (${discord})`;
  const why={
   not_found:'This key does not exist. Copy the newest key again, or ask for a new one.',
   revoked:'This key was revoked. Ask for a new one.',
   other_account:`This key was made for another Discord account. You are signed in as ${me}. Sign in with the right account, or ask for a key for this one.`,
   used:'This key was already used by another account.',
   expired:'This license has ended. Ask for a new key.',
   has_license:'You already have an active license, so this key was not used. Reload the page.',
   refused:'License already redeemed, unavailable or not issued to this Discord account',
  };
  const done=await redeem(hash,discord);
  if(done?.status!=='ok'){
   console.error('License refused:',done?.status,discord);
   throw httpError(409,why[done?.status]||why.refused);
  }
  clearAccessCache(discord);
  await audit(user,'license.claim',{target:discord,detail:{type:'account'}});
  return send(res,200,{ok:true});
 }
 const license=await requireLicense(user);
 if(license.role!=='owner'||!license.enterprise)throw httpError(403,'Enterprise owner required');
 identity=typeof identity==='string'?identity.trim():'';
 // A license key works in place of the Discord ID: it stands for the person it was made for.
 if(action==='add'&&/^HS-[A-F0-9]{32}$/i.test(identity)){
  const hash=crypto.createHash('sha256').update(identity.toUpperCase()).digest('hex');
  const rows=await sb(`hs_account_licenses?license_key=eq.${enc(hash)}&select=claimed_discord,discord_user_id`);
  identity=String(rows?.[0]?.claimed_discord||rows?.[0]?.discord_user_id||'');
  if(!identity)throw httpError(404,'This license key does not exist');
 }
 if(!/^\d{17,20}$/.test(identity))throw httpError(400,'Enter a Discord user ID or a license key');
 if(action==='add'&&identity===discord)throw httpError(400,'This is you. The owner already has a seat.');
 if(action==='add'){
  try{await sb('rpc/hs_add_account_member',{method:'POST',body:{p_license:license.id,p_owner:discord,p_member:identity}});}
  catch(e){
   const m=String(e.message),max=Math.max(0,(Number(license.seats)||1)-1);
   if(/HS_FULL|Seats exhausted/.test(m))throw httpError(409,`All ${max} member places are used. Remove a member or ask for more seats.`);
   if(/HS_ALREADY_HERE/.test(m))throw httpError(409,'This person is already a member here');
   if(/HS_OTHER_ENTERPRISE/.test(m))throw httpError(409,'This person is a member of another enterprise. He has to be removed there first.');
   if(/HS_OWNER/.test(m))throw httpError(400,'This is you. The owner already has a seat.');
   // the database still has the older function, which refuses everybody who has a license
   if(/Already licensed/.test(m))throw httpError(409,'This person already has a license. To allow this, run FIX-ENTERPRISE-MEMBERS-V30.sql in Supabase.');
   if(/duplicate key/i.test(m))throw httpError(409,'The database refused this member. Run FIX-ENTERPRISE-MEMBERS-V30.sql in Supabase, then try again.');
   throw e;
  }
 }else if(action==='remove'){
  await sb(`hs_account_license_members?license_id=eq.${enc(license.id)}&discord_id=eq.${enc(identity)}`,{method:'DELETE'});
 }else throw httpError(400,'Unknown action');
 clearAccessCache(identity);
 await audit(user,action==='add'?'enterprise.member_add':'enterprise.member_remove',{target:identity,detail:{license_id:license.id,owner:discord}});
 return send(res,200,{ok:true});
});
