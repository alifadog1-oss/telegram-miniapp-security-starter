const enc = new TextEncoder();
export const MAX_AGE = 300;
export const FUTURE_SKEW = 30;
export const SESSION_AGE = 300;
const idPattern = /^[1-9][0-9]{0,15}$/;
export function validId(value) {
  return typeof value === 'string' && idPattern.test(value) && Number.isSafeInteger(Number(value));
}
export function configured(env) {
  return typeof env.BOT_TOKEN === 'string' && /^[0-9]+:[A-Za-z0-9_-]{20,}$/.test(env.BOT_TOKEN)
    && typeof env.SESSION_SECRET === 'string' && /^[A-Za-z0-9_-]{43,}$/.test(env.SESSION_SECRET)
    && typeof env.ALLOWED_USER_IDS === 'string' && env.ALLOWED_USER_IDS.split(',').every(validId)
    && !!env.REPLAY;
}
export function allowed(env, id) {
  return validId(id) && env.ALLOWED_USER_IDS.split(',').includes(id);
}
const bytes = value => typeof value === 'string' ? enc.encode(value) : value;
const key = (secret, usages) => crypto.subtle.importKey('raw', bytes(secret), {name:'HMAC',hash:'SHA-256'}, false, usages);
async function sign(secret, message) {
  return new Uint8Array(await crypto.subtle.sign('HMAC', await key(secret,['sign']), bytes(message)));
}
async function verify(secret, message, signature) {
  return crypto.subtle.verify('HMAC', await key(secret,['verify']), signature, bytes(message));
}
const hexBytes = hex => Uint8Array.from(hex.match(/../g), x => parseInt(x,16));
const b64 = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64 = value => Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')), c=>c.charCodeAt(0));
export async function verifyInitData(raw, botToken, now = Math.floor(Date.now()/1000)) {
  if (typeof raw !== 'string' || raw.length > 16384 || !raw) return null;
  // Strict form decoding rejects malformed UTF-8/escapes and duplicate fields.
  const fields = new Map();
  try {
    for (const part of raw.split('&')) {
      const pos = part.indexOf('=');
      if (pos < 1) return null;
      const decode = value => decodeURIComponent(value.replace(/\+/g,' '));
      const name = decode(part.slice(0,pos)), value = decode(part.slice(pos+1));
      if (!/^[A-Za-z0-9_]+$/.test(name) || /[\r\n]/.test(value) || fields.has(name)) return null;
      fields.set(name,value);
    }
  } catch { return null; }
  const hash = fields.get('hash');
  const date = fields.get('auth_date');
  if (!hash || !/^[0-9a-f]{64}$/.test(hash) || !date || !/^[1-9][0-9]{0,11}$/.test(date)) return null;
  const authDate = Number(date);
  if (!Number.isSafeInteger(authDate) || authDate > now+FUTURE_SKEW || now-authDate > MAX_AGE) return null;
  // Bot-token validation excludes hash only; signature (if supplied) is signed too.
  const data = [...fields].filter(([name])=>name !== 'hash').sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,v])=>k+'='+v).join('\n');
  const derived = await sign('WebAppData',botToken);
  if (!await verify(derived,data,hexBytes(hash))) return null;
  try {
    const user = JSON.parse(fields.get('user'));
    if (!Number.isSafeInteger(user.id) || !validId(String(user.id))) return null;
    return {id:String(user.id),hash,expires:authDate+MAX_AGE+1};
  } catch { return null; }
}
export async function mintSession(secret,id,now=Math.floor(Date.now()/1000)) {
  const nonce=b64(crypto.getRandomValues(new Uint8Array(16)));
  const body='v1.'+id+'.'+(now+SESSION_AGE)+'.'+nonce;
  return body+'.'+b64(await sign(secret, body));
}
export async function verifySession(secret,token,now=Math.floor(Date.now()/1000)) {
  if (typeof token !== 'string' || token.length>256) return null;
  const parts=token.split('.');
  if (parts.length!==5 || parts[0]!=='v1' || !validId(parts[1]) || !/^[1-9][0-9]{0,11}$/.test(parts[2])
      || !/^[A-Za-z0-9_-]{22}$/.test(parts[3]) || !/^[A-Za-z0-9_-]{43}$/.test(parts[4])) return null;
  const expiry=Number(parts[2]);
  if (expiry<=now || expiry>now+SESSION_AGE) return null;
  const signature=unb64(parts[4]);
  if (b64(signature)!==parts[4]) return null;
  return await verify(secret,parts.slice(0,4).join('.'),signature)?parts[1]:null;
}
