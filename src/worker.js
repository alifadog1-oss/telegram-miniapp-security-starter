import {configured,allowed,verifyInitData,mintSession,verifySession} from './auth.js';
const SECURITY = {
  'Cache-Control':'no-store, private',
  'Content-Security-Policy':"default-src 'none'; script-src 'self' https://telegram.org; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors https://web.telegram.org https://*.telegram.org",
  'Referrer-Policy':'no-referrer',
  'X-Content-Type-Options':'nosniff',
  'Permissions-Policy':'camera=(), microphone=(), geolocation=()',
  'Strict-Transport-Security':'max-age=31536000',
};
const respond = (body,status=200,type='application/json') => new Response(type==='application/json'?JSON.stringify(body):body,{status,headers:{...SECURITY,'Content-Type':type+'; charset=utf-8'}});
const failure = status => respond({error:status===503?'Unavailable':'Request denied'},status);
const html='<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Private Mini App</title><script src="https://telegram.org/js/telegram-web-app.js"></script><script src="/app.js" defer></script></head><body><h1>Private Mini App</h1><p id="message">Checking authorization…</p></body></html>';
const javascript=`(async () => {
  const message = document.getElementById('message');
  try {
    const app = window.Telegram?.WebApp;
    if (!app?.initData) throw new Error();
    app.ready();
    const login = await fetch('/api/session', {method:'POST',headers:{'Content-Type':'text/plain'},body:app.initData,cache:'no-store'});
    if (!login.ok) throw new Error();
    const {token}=await login.json();
    const result=await fetch('/api/private',{headers:{Authorization:'Bearer '+token},cache:'no-store'});
    if (!result.ok) throw new Error();
    message.textContent=(await result.json()).message;
  } catch { message.textContent='Access denied or expired. Reopen from Telegram.'; }
})();`;
// Bound body reading, without buffering an unlimited request.
async function readSmallBody(request) {
  const reader=request.body?.getReader(); if(!reader) return null;
  const chunks=[];let size=0;
  try {
    while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>16384){await reader.cancel();return null;}chunks.push(value);}
    const out=new Uint8Array(size);let offset=0;for(const c of chunks){out.set(c,offset);offset+=c.length;}
    return new TextDecoder('utf-8',{fatal:true}).decode(out);
  } catch { return null; } finally {reader.releaseLock();}
}
export default {async fetch(request,env) {
  try {
    const url=new URL(request.url);
    if (!configured(env)) return failure(503);
    if (url.search) return failure(400);
    if (request.method==='GET' && url.pathname==='/') return respond(html,200,'text/html');
    if (request.method==='GET' && url.pathname==='/app.js') return respond(javascript,200,'text/javascript');
    if (request.method==='POST' && url.pathname==='/api/session') {
      if (request.headers.get('Origin')!==url.origin || request.headers.get('Content-Type')?.split(';')[0].trim()!=='text/plain') return failure(403);
      const identity=await verifyInitData(await readSmallBody(request),env.BOT_TOKEN);
      if (!identity) return failure(401);
      if (!allowed(env,identity.id)) return failure(403);
      const replay=env.REPLAY.get(env.REPLAY.idFromName(identity.hash));
      const consumed=await replay.fetch('https://internal/consume',{method:'POST',body:String(identity.expires)});
      if (consumed.status===409) return failure(401);
      if (!consumed.ok) return failure(503);
      return respond({token:await mintSession(env.SESSION_SECRET,identity.id)});
    }
    if (request.method==='GET' && url.pathname==='/api/private') {
      const match=request.headers.get('Authorization')?.match(/^Bearer ([A-Za-z0-9_.-]+)$/);
      const id=match && await verifySession(env.SESSION_SECRET,match[1]);
      if (!id) return failure(401);
      if (!allowed(env,id)) return failure(403);
      return respond({message:'Authorized. Private content belongs behind this check.'});
    }
    return failure(404);
  } catch {return failure(503);}
}};
// Internal namespace only. One Durable Object per signed launch fingerprint.
export class ReplayGuard {
  constructor(state){this.storage=state.storage;}
  async fetch(request) {
    if(request.method!=='POST'||new URL(request.url).pathname!=='/consume')return new Response(null,{status:404});
    const expiry=Number(await request.text())*1000;
    const now=Date.now();
    if (!Number.isSafeInteger(expiry)||expiry<=now||expiry>now+331000)return new Response(null,{status:400});
    const accepted=await this.storage.transaction(async tx=>{
      if(await tx.get('used'))return false;
      await tx.put('used',true);
      // SQLite-backed storage operations on the top-level object join the transaction.
      await this.storage.setAlarm(expiry+1000);
      return true;
    });
    return new Response(null,{status:accepted?204:409});
  }
  async alarm(){await this.storage.deleteAlarm();await this.storage.deleteAll();}
}
