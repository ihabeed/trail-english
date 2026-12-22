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
 if(raw.length>50000)return respond({},413)
 const {action,user,secret,state,rev,owner,remember,confirmDelete}=JSON.parse(raw)
 const now=Date.now(), db=env.DB, q=(sql,...args)=>db.prepare(sql).bind(...args)
 const [active,...saved]=(r.headers.get('Cookie')?.match(/(?:^|; *)__Host-trail=([^;]+)/)?.[1]||'').split('.').slice(0,7)
 const tok=await digest(active||'')
 const pack=(current,others)=>[current||'-',...others].join('.')
 const send=u=>respond({name:u.display,s:u.progress?JSON.parse(u.progress):null,rev:u.rev})
 const session=key=>q('SELECT u.name,u.display FROM sessions t JOIN users u ON u.name=t.name WHERE t.token=? AND t.expires>?',key,now).first()
 const list=async()=>{const items=[]
 for(const rawToken of saved){
 if(!/^[a-f0-9]{64}$/.test(rawToken))continue
 const key=await digest(rawToken),u=await session(key)
 if(u)items.push({...u,key,rawToken})
 }
 return items}
 if(['accounts','switch','logout','logoutAll'].includes(action)){
 const cur=await session(tok),items=await list()
 if(action==='accounts')return respond({names:items.filter(x=>x.name!==cur?.name).map(x=>x.display)})
 if((cur?.display||'')!==owner)return respond({},409)
 if(action==='logoutAll'){
 await db.batch([tok,...items.map(x=>x.key)].map(key=>q('DELETE FROM sessions WHERE token=?',key)))
 return respond({},200,'clear')
 }
 const rest=items.filter(x=>x.name!==cur?.name)
 if(action==='logout'){
 await q('DELETE FROM sessions WHERE token=?',tok).run()
 return respond({},200,rest.length?pack('',rest.map(x=>x.rawToken)):'clear')
 }
 const chosen=rest.find(x=>x.display===user)
 if(user&&!chosen)return respond({},401)
 const others=rest.filter(x=>x!==chosen).map(x=>x.rawToken)
 if(cur&&remember===true){
 if(others.length>=6)return respond({},422)
 others.unshift(active)
 }else if(cur)await q('DELETE FROM sessions WHERE token=?',tok).run()
 return respond({},200,pack(chosen?.rawToken,others))
 }
 if(action==='me'||action==='save'){
 const u=await q('SELECT u.display,u.progress,u.rev,u.name FROM sessions t JOIN users u ON t.name=u.name WHERE t.token=? AND t.expires>?',tok,now).first()
 if(!u)return respond({},401)
 if(action==='me')return send(u)
 const valid=i=>Number.isInteger(i)&&i>=0&&i<36
 if(owner!==u.display||!state||!valid(state.next)||![state.errors,state.done].every(a=>Array.isArray(a)&&a.length<=36&&a.every(valid))||!state.daily||!Object.entries(state.daily).every(([k,v])=>/^\d{4}-\d\d-\d\d$/.test(k)&&Number.isSafeInteger(v)&&v>=0))return respond({},400)
 const profile=state.profile||{}
 if(typeof profile!=='object'||Array.isArray(profile)||!Object.entries(profile).every(([k,v])=>typeof v==='string'&&['name','city','food','age','hobby','country','level'].includes(k)&&(!v||(k==='age'?/^\d{1,3}$/.test(v)&&+v>=2&&+v<=119:k==='country'?/^[A-Z]{2}$/.test(v):k==='level'?['pre','A1','A2','B1','B2','C1','C2'].includes(v):/^[A-Za-z][A-Za-z ']{0,31}$/.test(v)))))return respond({},400)
 const writing=state.writing===undefined?(JSON.parse(u.progress||'{}').writing||[]):state.writing
 const validAttempt=x=>x&&Number.isInteger(x.i)&&x.i>=0&&x.i<40&&typeof x.ok==='boolean'&&Number.isSafeInteger(x.time)&&x.time>=0&&x.time<=8640000000000000&&[x.raw,x.form,x.model].every(v=>typeof v==='string'&&v.length>0&&v.length<=180)
 if(!Array.isArray(writing)||writing.length>40||!writing.every(validAttempt))return respond({},400)
 const history=writing.map(({i,ok,time,raw,form,model})=>({i,ok,time,raw,form,model}))
 const previous=JSON.parse(u.progress||'{}')
 const vocab=state.vocab===undefined?(previous.vocab||{}):state.vocab
 const validVocab=([key,value])=>/^v1-(a1|a2|b1|b2|c1|c2)-[01][0-9]$/.test(key)&&Array.isArray(value)&&value.length===4&&value.every(Number.isSafeInteger)&&value[0]>=0&&value[0]<=now+365*86400000&&value[1]>=0&&value[1]<=6&&value[2]>=1&&value[2]<=10000&&value[3]>=0&&value[3]<=value[2]
 if(!vocab||typeof vocab!=='object'||Array.isArray(vocab)||Object.keys(vocab).length>120||!Object.entries(vocab).every(validVocab))return respond({},400)
 const skills=state.skills===undefined?(previous.skills||{}):state.skills
 const validScore=x=>x&&Number.isSafeInteger(x.at)&&x.at>=0&&x.at<=now+86400000&&Array.isArray(x.scores)&&x.scores.length===3&&x.scores.every((v,i)=>v===null&&i===1||Number.isInteger(v)&&v>=0&&v<=2)
 if(!skills||typeof skills!=='object'||Array.isArray(skills)||Object.keys(skills).length>6||!Object.entries(skills).every(([k,v])=>/^[0-5]$/.test(k)&&Array.isArray(v)&&v.length<=8&&v.every(validScore)))return respond({},400)
 const grammar=state.grammar===undefined?(previous.grammar||{}):state.grammar
 if(!grammar||typeof grammar!=='object'||Array.isArray(grammar)||Object.keys(grammar).length>52||!Object.entries(grammar).every(([k,v])=>/^(0|[1-9]|[1-4][0-9]|5[01])$/.test(k)&&Number.isSafeInteger(v)&&v>=0&&v<=now+86400000))return respond({},400)
 const p=JSON.stringify({writing:history,vocab,skills,grammar,profile,next:state.next,done:[...new Set(state.done)],errors:[...new Set(state.errors)],daily:state.daily})
 const result=await q('UPDATE users SET progress=?,rev=rev+1 WHERE name=? AND rev=?',p,u.name,rev).run()
 return result.meta.changes?respond({rev:rev+1}):respond({},409)
 }
 if(!['login','register','delete'].includes(action)||typeof user!=='string'||!/^[A-Za-z][A-Za-z0-9_]{1,23}$/.test(user)||typeof secret!=='string'||!/^[a-f0-9]{64}$/.test(secret))return respond({},400)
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
 if(action==='delete'){
 const cur=await session(tok)
 if(confirmDelete!==true||!cur||cur.name!==name||cur.display!==owner)return respond({},403)
 const others=(await list()).filter(x=>x.name!==name).map(x=>x.rawToken)
 const deleted=await db.batch([q('DELETE FROM sessions WHERE name=? AND EXISTS (SELECT 1 FROM users WHERE name=? AND hash=?)',name,name,hash),q('DELETE FROM users WHERE name=? AND hash=?',name,hash)])
 if(!deleted[1].meta.changes)return respond({},409)
 return respond({},200,others.length?pack('',others):'clear')
 }
 const token=random()
 const parked=await list()
 const others=parked.filter(x=>x.name!==name).map(x=>x.rawToken)

 await db.batch([...parked.filter(x=>x.name===name).map(x=>q('DELETE FROM sessions WHERE token=?',x.key)),q('DELETE FROM limits WHERE expires<?',now),q('DELETE FROM sessions WHERE expires<? OR token=?',now,tok),q('INSERT INTO sessions VALUES (?,?,?)',await digest(token),name,now+2592000000)])
 return respond({name:u.display,rev:u.rev,s:u.progress?JSON.parse(u.progress):null},200,pack(token,others))
 }catch{return respond({},500)}
}

