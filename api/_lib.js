import {createClient} from '@supabase/supabase-js';
import {createHash,createHmac,randomBytes,timingSafeEqual} from 'node:crypto';
export function db(){if(!process.env.SUPABASE_URL||!process.env.SUPABASE_SECRET_KEY)throw Error('Missing Supabase env vars');return createClient(process.env.SUPABASE_URL,process.env.SUPABASE_SECRET_KEY,{auth:{persistSession:false,autoRefreshToken:false}})}
export const sha=s=>createHash('sha256').update(String(s)).digest('hex');
export const ipHash=ip=>createHmac('sha256',process.env.SESSION_SECRET||'').update(String(ip||'unknown')).digest('hex');
export const getIp=req=>String(req.headers['x-forwarded-for']||req.socket?.remoteAddress||'').split(',')[0].trim().replace(/^::ffff:/,'');
export function sendJson(res,status,obj){res.status(status).setHeader('Cache-Control','no-store');res.setHeader('Content-Type','application/json');res.end(JSON.stringify(obj))}
export function readJson(req){return new Promise((ok,bad)=>{let s='';req.on('data',c=>{s+=c;if(s.length>20000)bad(Error('Too large'))});req.on('end',()=>{try{ok(s?JSON.parse(s):{})}catch{bad(Error('Bad JSON'))}});req.on('error',bad)})}
export function cookie(req){const x=(req.headers.cookie||'').split(';').map(v=>v.trim()).find(v=>v.startsWith('wet_session='));return x?decodeURIComponent(x.slice(12)):''}
export function setCookie(res,t){res.setHeader('Set-Cookie',`wet_session=${encodeURIComponent(t)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=86400`)}
export function clearCookie(res){res.setHeader('Set-Cookie','wet_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0')}
export async function requireSession(req){const t=cookie(req);if(!t)return null;const {data,error}=await db().from('access_keys').select('id,revoked_at,expires_at,bound_ip_hash').eq('session_hash',sha(t)).maybeSingle();if(error||!data||data.revoked_at||(data.expires_at&&new Date(data.expires_at)<new Date())||data.bound_ip_hash!==ipHash(getIp(req)))return null;return {id:data.id}}
export const newKey=()=> 'WET-'+randomBytes(18).toString('base64url').toUpperCase();
export function safeEqual(a,b){const x=Buffer.from(String(a)),y=Buffer.from(String(b));return x.length===y.length&&timingSafeEqual(x,y)}
