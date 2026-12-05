import {createServer} from 'node:http'
import {readFileSync} from 'node:fs'
import {DatabaseSync} from 'node:sqlite'
import {randomUUID as uuid,scryptSync,randomBytes,createHash,timingSafeEqual} from 'node:crypto'
const html=readFileSync(new URL('Sadaily_Site.html',import.meta.url),'utf8')
const {initial,act}=await import('data:text/javascript;base64,'+Buffer.from(html.split('/* CORE */')[1]+';export{initial,act}').toString('base64'))
const db=new DatabaseSync(process.env.RAILWAY_VOLUME_MOUNT_PATH+'/community.sqlite'),sql=x=>db.prepare(x)
db.exec('CREATE TABLE IF NOT EXISTS community(data TEXT); CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY,salt TEXT,hash BLOB);CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,id TEXT,expires INTEGER)')
if(!sql('SELECT 1 FROM community').get())sql('INSERT INTO community VALUES(?)').run(JSON.stringify(initial()))
const digest=x=>createHash('sha256').update(x).digest('hex')
let attempts=[]
createServer(async(req,res)=>{
res.setHeader('Cache-Control','no-store');res.setHeader('X-Frame-Options','DENY')
if(req.headers.host!==process.env.RAILWAY_PUBLIC_DOMAIN){res.writeHead(403);return res.end()}
if(req.method==='GET'&&req.url==='/'){res.setHeader('Content-Type','text/html;charset=utf-8');return res.end(html)}
res.setHeader('Content-Type','application/json')
let tx=false
try{
if(req.method!=='POST'||req.url!=='/api'||req.headers.origin!=='https://'+req.headers.host)throw Error('Invalid request')
let body='';req.setEncoding('utf8')
for await(let x of req){body+=x;if(body.length>800000)throw Error('Photo too large')}
let a=JSON.parse(body),token=digest(req.headers.cookie?.match(/(?:^|; *)sadaily=([a-f0-9]+)/)?.[1]||'')
db.exec('BEGIN IMMEDIATE');tx=true
let d=JSON.parse(sql('SELECT data FROM community').get().data),me=sql('SELECT id FROM sessions WHERE token=? AND expires>?').get(token,Date.now())?.id
if(['join','login'].includes(a.op)){
attempts=attempts.filter(t=>Date.now()-t<60000);if(attempts.length>=20)throw Error('Try again in a minute');attempts.push(Date.now())
let id=String(a.handle||"").toLowerCase(),pw=a.password
if(!/^[a-z][a-z0-9_]{2,19}$/.test(id)||typeof pw!=='string'||pw.length<10||pw.length>128)throw Error('Use a 3–20 character username starting with a letter and a password of 10–128 characters.')
let acc=sql('SELECT * FROM accounts WHERE id=?').get(id),salt=acc?.salt||uuid(),hash=scryptSync(pw,salt,64)
if(a.op==='join'){
if(d.people.some(u=>u.id===id))throw Error('Username taken')
sql('INSERT INTO accounts VALUES(?,?,?)').run(id,salt,hash)
d.people.push({id,name:id,bio:'',following:[],saved:[]})
}else if(!acc||!timingSafeEqual(hash,acc.hash))throw Error('Incorrect username or password')
me=id
let secret=randomBytes(32).toString('hex')
sql('DELETE FROM sessions WHERE token=? OR expires<?').run(token,Date.now())
sql('INSERT INTO sessions VALUES(?,?,?)').run(digest(secret),me,Date.now()+86400000)
res.setHeader('Set-Cookie','sadaily='+secret+'; Secure; HttpOnly; SameSite=Strict; Path=/')
}else if(a.op==='logout'){sql('DELETE FROM sessions WHERE token=?').run(token);me=null}
if(me&&['post','share','message','profile','comment','join','follow','like'].includes(a.op)&&JSON.stringify(d).length>20000000)throw Error('Community storage limit reached.')
let result=me?act(d,me,a):null
if(me&&a.op!=='read')sql('UPDATE community SET data=?').run(JSON.stringify(d))
db.exec('COMMIT');tx=false;res.end(JSON.stringify(result))
}catch(e){if(tx)db.exec('ROLLBACK');res.writeHead(400);res.end(JSON.stringify({error:e.code?'Storage error':e.message}))}
}).listen(Number(process.env.PORT||8080),'0.0.0.0')