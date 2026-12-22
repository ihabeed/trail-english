const encode=s=>new TextEncoder().encode(s)
const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('')
const random=()=>hex(crypto.getRandomValues(new Uint8Array(32)))
const digest=async s=>hex(await crypto.subtle.digest('SHA-256',encode(s)))
async function derive(p,salt){
 const key=await crypto.subtle.importKey('raw',encode(p),'PBKDF2',false,['deriveBits'])
 return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:encode(salt),iterations:100000},key,256))
}
const respond=(body,status=200,cookie)=>Response.json(body,{status,headers:{'Cache-Control':'no-store',...(cookie?{'Set-Cookie':'__Host-trail='+cookie+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+(cookie==='clear'?0:2592000)}:{})}})
export async function onRequest({env,request:r,waitUntil}){
 try{
 const url=new URL(r.url)
 if(r.method!=='POST'||r.headers.get('Origin')!==url.origin||r.headers.get('Content-Type')!=='application/json')return respond({},403)
 const raw=await r.text()
 if(raw.length>16000)return respond({},413)
 const {action,user,secret,state,rev,owner}=JSON.parse(raw)
 const now=Date.now(), db=env.DB, q=(sql,...args)=>db.prepare(sql).bind(...args)
 const tok=await digest((r.headers.get('Cookie')||'').match(/(?:^|; *)__Host-trail=([a-f0-9]{64})/)?.[1]||'')
 const send=u=>respond({name:u.display,s:u.progress?JSON.parse(u.progress):null,rev:u.rev})
 if(action==='logout'){await q('DELETE FROM sessions WHERE token=?',tok).run();return respond({},200,'clear')}
 if(action==='me'||action==='save'){
 const u=await q('SELECT u.display,u.progress,u.rev,u.name FROM sessions t JOIN users u ON t.name=u.name WHERE t.token=? AND t.expires>?',tok,now).first()
 if(!u)return respond({},401)
 if(action==='me')return send(u)
 const valid=i=>Number.isInteger(i)&&i>=0&&i<36
 if(owner!==u.display||!state||!valid(state.next)||![state.errors,state.done].every(a=>Array.isArray(a)&&a.length<=36&&a.every(valid))||!state.daily||!Object.entries(state.daily).every(([k,v])=>/^\d{4}-\d\d-\d\d$/.test(k)&&Number.isSafeInteger(v)&&v>=0))return respond({},400)
 const profile=state.profile||{}
 if(typeof profile!=='object'||Array.isArray(profile)||!Object.entries(profile).every(([k,v])=>typeof v==='string'&&['name','city','food','age','hobby','country'].includes(k)&&(!v||(k==='age'?/^\d{1,3}$/.test(v)&&+v>=2&&+v<=119:k==='country'?/^[A-Z]{2}$/.test(v):/^[A-Za-z][A-Za-z ']{0,31}$/.test(v)))))return respond({},400)
 const p=JSON.stringify({profile,next:state.next,done:[...new Set(state.done)],errors:[...new Set(state.errors)],daily:state.daily})
 const result=await q('UPDATE users SET progress=?,rev=rev+1 WHERE name=? AND rev=?',p,u.name,rev).run()
 return result.meta.changes?respond({rev:rev+1}):respond({},409)
 }
 if(!['login','register'].includes(action)||typeof user!=='string'||!/^[A-Za-z][A-Za-z0-9_]{1,23}$/.test(user)||typeof secret!=='string'||!/^[a-f0-9]{64}$/.test(secret))return respond({},400)
 const name=user.toLowerCase(),windowId=Math.floor(now/600000),ip=await digest(r.headers.get('CF-Connecting-IP')||'local')
 const limits=await db.batch([ip,'u:'+name].map(k=>q('INSERT INTO limits VALUES (?,1,?) ON CONFLICT(k) DO UPDATE SET v=v+1 RETURNING v',k+windowId,now+600000)))
 if(limits[0].results[0].v>35||limits[1].results[0].v>12)return respond({},429)
 let u=await q('SELECT * FROM users WHERE name=?',name).first()
 const salt=u?.salt||random(), hash=await derive(secret,salt)
 if(action==='register'){
 if(u)return respond({},409)
 const result=await q('INSERT OR IGNORE INTO users(name,display,salt,hash) VALUES (?,?,?,?)',name,user,salt,hash).run()
 if(!result.meta.changes)return respond({},409)
 u={display:user,rev:0}
 }else if(!u||!crypto.subtle.timingSafeEqual(encode(hash),encode(u.hash)))return respond({},401)
 const token=random()
 await db.batch([q('DELETE FROM limits WHERE expires<?',now),q('DELETE FROM sessions WHERE expires<? OR token=?',now,tok),q('INSERT INTO sessions VALUES (?,?,?)',await digest(token),name,now+2592000000)])
 return respond({name:u.display,rev:u.rev,s:u.progress?JSON.parse(u.progress):null},200,token)
 }catch{return respond({},500)}
}
