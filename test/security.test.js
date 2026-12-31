import test from 'node:test';
import assert from 'node:assert/strict';
import {createHmac} from 'node:crypto';
import worker,{ReplayGuard} from '../src/worker.js';
import {verifyInitData,mintSession,verifySession} from '../src/auth.js';
const BOT='12345:synthetic_token_for_local_tests_only';
const SECRET='synthetic_session_secret_for_local_tests_only_1234567890';
const NOW=Math.floor(Date.now()/1000);
function launch(fields={}) {
  const values={auth_date:String(NOW),user:JSON.stringify({id:42,first_name:'Test'}),query_id:'synthetic',...fields};
  const check=Object.keys(values).sort().map(k=>k+'='+values[k]).join('\n');
  const key=createHmac('sha256','WebAppData').update(BOT).digest();
  return new URLSearchParams({...values,hash:createHmac('sha256',key).update(check).digest('hex')}).toString();
}
function env(){
  const guards=new Map();
  return {BOT_TOKEN:BOT,SESSION_SECRET:SECRET,ALLOWED_USER_IDS:'42',REPLAY:{idFromName:x=>x,get(x){
    if(!guards.has(x)){
      let used, queue=Promise.resolve();
      const storage={setAlarm:async()=>{},transaction(fn){const next=queue.then(()=>fn({get:async()=>used,put:async(_,v)=>{used=v;},setAlarm:async()=>{}}));queue=next.catch(()=>{});return next;}};
      guards.set(x,new ReplayGuard({storage}));
    }
    return {fetch:(url,init)=>guards.get(x).fetch(new Request(url,init))};
  }}};
}
const req=(path,init)=>new Request('https://example.test'+path,init);
const login=(e,data=launch(),origin='https://example.test')=>worker.fetch(req('/api/session',{method:'POST',headers:{Origin:origin,'Content-Type':'text/plain'},body:data}),e);
test('valid signature, optional signature field, reordered parameters',async()=>{
 let data=launch({signature:'synthetic-signature'});
 assert.equal((await verifyInitData(data,BOT,NOW)).id,'42');
 assert.equal((await verifyInitData(data.split('&').reverse().join('&'),BOT,NOW)).id,'42');
});
test('tampered, malformed, duplicate, future, expired and wrong-bot launches fail',async()=>{
 for(const raw of [launch().replace('synthetic','changed'),launch()+'&user=bad',launch()+'&hash='+('0'.repeat(64)),launch()+'&z=%GG',launch({auth_date:String(NOW-301)}),launch({auth_date:String(NOW+31)}),launch({user:'{"id":"42"}'}),launch({user:'{"id":0}'}),launch()+'&x=a%0Ab',launch({auth_date:'01'})])
  assert.equal(await verifyInitData(raw,BOT,NOW),null,raw);
 assert.equal(await verifyInitData(launch(),'different_bot',NOW),null);
});
test('missing config is fail closed; anonymous, CORS and unknown assets denied',async()=>{
 const e=env();
 assert.equal((await worker.fetch(req('/api/private'),{})).status,503);
 assert.equal((await worker.fetch(req('/api/private'),e)).status,401);
 assert.equal((await worker.fetch(req('/data.json'),e)).status,404);
 assert.equal((await worker.fetch(req('/api/session',{method:'OPTIONS'}),e)).status,404);
 assert.equal((await login(e,launch(),'https://other.test')).status,403);
 assert.equal((await worker.fetch(req('/api/private?token=secret'),e)).status,400);
 const r=await worker.fetch(req('/'),e);
 assert.equal(r.status,200);assert.match(r.headers.get('Content-Security-Policy'),/default-src 'none'/);
 assert.match(r.headers.get('Cache-Control'),/no-store/);
 assert.equal(r.headers.get('Access-Control-Allow-Origin'),null);
 assert.doesNotMatch(await r.text(),/synthetic|SESSION_SECRET|ALLOWED_USER_IDS/);
});
test('strict server allowlist, replay under concurrent exchange, bearer auth, revocation',async()=>{
 const e=env();
 assert.equal((await login(e,launch({user:'{"id":43}'}))).status,403);
 const attempts=await Promise.all([login(e),login(e),login(e)]);
 assert.deepEqual(attempts.map(x=>x.status).sort(),[200,401,401]);
 const {token}=await attempts.find(x=>x.ok).json();
 const read=()=>worker.fetch(req('/api/private',{headers:{Authorization:'Bearer '+token}}),e);
 const r=await read();assert.equal(r.status,200);assert.match(r.headers.get('Cache-Control'),/no-store/);
 assert.equal((await login(e)).status,401);
 e.ALLOWED_USER_IDS='43';assert.equal((await read()).status,403);
});
test('session expiry, invalid signatures and future claims',async()=>{
 const token=await mintSession(SECRET,'42',NOW);
 assert.equal(await verifySession(SECRET,token,NOW),'42');
 assert.equal(await verifySession(SECRET,token,NOW+300),null);
 assert.equal(await verifySession(SECRET,token,NOW-1),null);
 assert.equal(await verifySession(SECRET,token.replace('.42.','.43.'),NOW),null);
 assert.equal(await verifySession('other',token,NOW),null);
});
test('oversize and replay backend outage fail closed',async()=>{
 const e=env();
 assert.equal((await login(e,'x'.repeat(16385))).status,401);
 e.REPLAY.get=()=>({fetch:()=>{throw Error('not safe to expose');}});
 const r=await login(e);assert.equal(r.status,503);assert.doesNotMatch(await r.text(),/not safe/);
});
