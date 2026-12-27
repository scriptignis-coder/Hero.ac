// Gives licenses back after a database change. Called by the bot command /restorelicenses, which reads
// what was issued from its own log messages. The license is already linked to the person: no key to enter.
import crypto from 'node:crypto';
import {wrap,send,readBody,httpError,sb,enc,audit,clearAccessCache} from './_lib.js';
const live=l=>!l.revoked&&(!l.expires_at||Date.parse(l.expires_at)>Date.now());
export default wrap(async(req,res)=>{
 if(req.method!=='POST')throw httpError(405,'Method not allowed');
 const secret=process.env.HS_BOT_LICENSE_SECRET;
 if(!secret)throw httpError(503,'HS_BOT_LICENSE_SECRET is not configured');
 const provided=Buffer.from(String(req.headers.authorization||'')),expected=Buffer.from(`Bearer ${secret}`);
 if(provided.length!==expected.length||!crypto.timingSafeEqual(provided,expected))throw httpError(401,'Unauthorized');
 const {licenses,apply=false}=readBody(req);
 if(!Array.isArray(licenses)||!licenses.length||licenses.length>50)throw httpError(400,'Send 1 to 50 licenses');
 const results=[];
 for(const l of licenses){
  const id=String(l?.discord_id||''),enterprise=l?.enterprise===true,seats=enterprise?Number(l.seats??10):1;
  const until=l?.expires_at===null?null:Date.parse(l?.expires_at);
  if(!/^\d{17,20}$/.test(id)||(until!==null&&!Number.isFinite(until))||(enterprise&&(!Number.isInteger(seats)||seats<2||seats>500))){results.push({discord_id:id,status:'invalid'});continue;}
  if(until!==null&&until<=Date.now()){results.push({discord_id:id,status:'expired'});continue;}
  try{
   const own=await sb(`hs_account_licenses?claimed_discord=eq.${enc(id)}&select=id,revoked,expires_at`)||[];
   if(own.some(live)){results.push({discord_id:id,status:'has_license'});continue;}
   if(!apply){results.push({discord_id:id,status:'ready'});continue;}
   // an ended license keeps the person's place, so it is released first
   for(const o of own)await sb(`hs_account_licenses?id=eq.${enc(o.id)}`,{method:'PATCH',body:{claimed_discord:null},prefer:'return=minimal'});
   const expires_at=until===null?null:new Date(until).toISOString(),now=new Date().toISOString();
   await sb('hs_account_licenses',{method:'POST',prefer:'return=minimal',body:{license_key:crypto.randomBytes(32).toString('hex'),discord_user_id:id,claimed_discord:id,redeemed_at:now,duration_unit:l.unit,duration_value:l.unit==='lifetime'?null:l.amount,expires_at,enterprise,seats,revoked:false}});
   clearAccessCache(id);
   await audit(null,'license.restore',{target:id,detail:{created_by:'HeRoShield Bot',license_type:enterprise?'Enterprise':'Personal',seats,expires_at}});
   results.push({discord_id:id,status:'restored'});
  }catch(e){console.error('license restore',id,e.message);results.push({discord_id:id,status:'failed',error:String(e.message).slice(0,160)});}
 }
 return send(res,200,{results});
});
