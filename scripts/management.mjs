import {randomBytes, scryptSync, timingSafeEqual} from 'node:crypto'
import {DatabaseSync} from 'node:sqlite'
import {createServer} from 'node:https'
import {readFileSync} from 'node:fs'
import {join} from 'node:path'

export function bootstrap(db, password) {
  const salt = randomBytes(16)
  db.exec(`
    CREATE TABLE administrator(salt BLOB, digest BLOB);
    CREATE TABLE customers(id TEXT PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE organizations(id TEXT PRIMARY KEY, customer TEXT REFERENCES customers(id), name TEXT NOT NULL);
    CREATE TABLE entitlements(org TEXT PRIMARY KEY REFERENCES organizations(id), plan TEXT, seats INTEGER);
    CREATE TABLE support(customer TEXT PRIMARY KEY REFERENCES customers(id), tier TEXT);
    PRAGMA user_version=1;
  `)
  db.prepare('INSERT INTO administrator VALUES (?,?)').run(salt,scryptSync(password,salt,32))
}

const resources = {
  customers: ['id','name'],
  organizations: ['id','customer','name'],
  entitlements: ['org','plan','seats'],
  support: ['customer','tier']
}
const limits = new Map([['Starter',50],['Professional',500],['Enterprise',Number.MAX_SAFE_INTEGER]])
const valid = (key,x,body) => {
  if (key==='name') return typeof x==='string' && x.trim() && x.length<=120
  if (key==='seats') return Number.isSafeInteger(x) && x>0 && x<=limits.get(body.plan)
  if (key==='plan') return limits.has(x)
  if (key==='tier') return ['standard','priority','premium'].includes(x)
  return typeof x==='string' && /^[a-zA-Z0-9_-]{1,100}$/.test(x)
}

// Global commercial administrator. Entitlements are allocations, never signed license overrides.
export function handle(db,method,path,authorization,raw='') {
  const auth = /^Bearer ([\w-]{43})$/.exec(authorization)
  const admin = db.prepare('SELECT * FROM administrator').get()
  if (!auth || !admin || !timingSafeEqual(admin.digest,scryptSync(auth[1],admin.salt,32)))
    return [401,{}]
  const match = /^\/api\/v1\/commercial\/([a-z]+)(?:\/([\w-]{1,100}))?$/.exec(path)
  if (!match || !Object.hasOwn(resources,match[1])) return [404,{}]
  const [,table,id] = match
  const fields = resources[table]
  const pk = fields[0]
  if (method==='GET') {
    if (!id) return [200,db.prepare(`SELECT * FROM ${table} ORDER BY ${pk}`).all()]
    const row = db.prepare(`SELECT * FROM ${table} WHERE ${pk}=?`).get(id)
    return row ? [200,row] : [404,{}]
  }
  if (!id) return [405,{}]
  try {
    if (method==='DELETE')
      return [db.prepare(`DELETE FROM ${table} WHERE ${pk}=?`).run(id).changes?204:404,null]
    if (method!=='PUT') return [405,{}]
    const body = JSON.parse(raw)
    if (!body || Object.keys(body).length!==fields.length-1 ||
        !fields.slice(1).every(k=>valid(k,body[k],body))) return [422,{}]
    const updates = fields.slice(1).map(k=>k+'=excluded.'+k)
    const guard = table==='organizations'?' WHERE organizations.customer=excluded.customer':''
    const result = db.prepare(`INSERT INTO ${table} (${fields}) VALUES (${fields.map(()=>'?')})
      ON CONFLICT(${pk}) DO UPDATE SET ${updates}${guard}`).run(id,...fields.slice(1).map(k=>body[k]))
    return [result.changes?200:409,{}]
  } catch(e) {
    if (e instanceof SyntaxError) return [400,{}]
    if (e.errcode===787) return [409,{}]
    throw e
  }
}

export function server(dir,tls=dir) {
  const db = new DatabaseSync(join(dir,'commercial.db'),{allowExtension:false})
  const https = createServer({cert:readFileSync(join(tls,'cert.pem')),key:readFileSync(join(tls,'key.pem')),
    minVersion:'TLSv1.2'},async(req,res)=>{
    res.setHeader('Cache-Control','no-store')
    res.setHeader('Content-Type','application/json')
    try {
      let body=''
      req.setEncoding('utf8')
      for await (const part of req) {
        body+=part
        if (body.length>4096) return res.writeHead(413).end()
      }
      const [status,data]=handle(db,req.method,req.url,req.headers.authorization,body)
      res.writeHead(status).end(JSON.stringify(data))
    } catch { res.writeHead(500).end() }
  })
  return https.on('close',()=>db.close())
}

