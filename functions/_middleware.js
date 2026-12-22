const enc=s=>new TextEncoder().encode(s)
const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('')
const digest=async s=>hex(await crypto.subtle.digest('SHA-256',enc(s)))
const base={'Cache-Control':'no-store, private','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'same-origin'}
const fallback='مخالفة سياسة استخدام الموقع.'
const esc=x=>String(x).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;')
function notice(reason){const nonce=hex(crypto.getRandomValues(new Uint8Array(16)));return new Response('<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#16152a"><title>الحساب محظور</title><style nonce="'+nonce+'">*{box-sizing:border-box}body{margin:0;min-height:100vh;min-height:100svh;background:#16152a;color:#fff1df;font:16px/1.7 Tahoma,Arial,sans-serif;display:grid;place-items:center;padding:20px}main{width:min(100%,580px);padding:clamp(22px,5vw,40px);border:1px solid #8f526b;border-radius:24px;background:#242039;text-align:center;overflow-wrap:anywhere}h1{font-size:clamp(25px,6vw,38px);margin:12px 0}p{color:#d6c6dc}.reason{font-size:20px;white-space:pre-wrap;background:#34243e;padding:18px;border-radius:12px;color:#fff}.icon{font-size:44px;color:#ff9ca5}button{font:inherit;border:0;border-radius:12px;color:#302137;background:#ffca9f;padding:13px 18px;min-height:44px;width:100%;cursor:pointer}small{color:#b5a5c4}</style></head><body><main><div class="icon" aria-hidden="true">⊘</div><small>TRAIL ENGLISH</small><h1>أنت محظور من هذا الموقع</h1><p>بسبب:</p><div class="reason" role="alert">'+esc(reason||fallback)+'</div><p>لا يمكنك الدخول بهذا الحساب حتى ترفع الإدارة الحظر عنه.</p><form method="post" action="/ban-logout"><button type="submit">الرجوع لتسجيل الدخول</button></form></main></body></html>',{status:403,headers:{...base,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'none'; style-src 'nonce-"+nonce+"'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"}})}
export async function onRequest(ctx){
 const r=ctx.request,url=new URL(r.url),[active,...saved]=((r.headers.get('Cookie')||'').match(/(?:^|; *)__Host-trail=([^;]+)/)?.[1]||'').split('.').slice(0,7)
 const logout=/^\/ban-logout\/?$/.test(url.pathname)
 if(logout&&(r.method!=='POST'||(r.headers.get('Origin')!==url.origin&&!(r.headers.get('Origin')===null&&r.headers.get('Sec-Fetch-Site')==='same-origin'))))return new Response('غير مصرح',{status:403,headers:base})
 // No DB work for anonymous visitors or parked-only session cookies.
 if(!/^[a-f0-9]{64}$/.test(active||''))return logout?new Response(null,{status:303,headers:{...base,Location:'/'}}):ctx.next()
 try{
 const now=Date.now(),token=await digest(active)
 const blocked=await ctx.env.DB.prepare('SELECT br.reason FROM trail_banned_sessions bs JOIN trail_account_status s ON s.name=bs.name AND s.blocked=1 LEFT JOIN trail_account_ban_reasons br ON br.name=bs.name WHERE bs.token=? AND bs.expires>?').bind(token,now).first()
 if(logout){
 const h={...base,Location:'/'}
 if(blocked){const others=saved.filter(x=>/^[a-f0-9]{64}$/.test(x));h['Set-Cookie']='__Host-trail='+(others.length?'-.'+others.join('.'):'clear')+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+(others.length?2592000:0)}
 return new Response(null,{status:303,headers:h})
 }
 if(blocked){const reason=blocked.reason||fallback;if(r.method==='GET'||r.method==='HEAD')return notice(reason);return Response.json({reason:'account_banned',banReason:reason,revokedSession:true},{status:403,headers:base})}
 }catch{return new Response('تعذر التحقق من صلاحية الحساب. جرّب بعد قليل.',{status:503,headers:{...base,'Content-Type':'text/plain; charset=utf-8'}})}
 return ctx.next()
}
