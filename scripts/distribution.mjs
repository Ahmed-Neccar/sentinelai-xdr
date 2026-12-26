// Offline commercial management installation. Stop the service before switching releases.
import {DatabaseSync} from 'node:sqlite'
import {randomBytes,X509Certificate,createPrivateKey,createHash} from 'node:crypto'
import {mkdirSync,statfsSync,writeFileSync,readFileSync,copyFileSync,renameSync,mkdtempSync,constants} from 'node:fs'
import {join,resolve} from 'node:path'
import {gzipSync,gunzipSync} from 'node:zlib'
import {pathToFileURL} from 'node:url'
import {verify} from './candidate.mjs'
import {bootstrap} from './management.mjs'
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'

const files=['management.mjs','commercial.mjs','distribution.mjs','candidate.mjs']
const save=(path,data)=>writeFileSync(path,data,{mode:0o600,flag:'wx'})
const hash=data=>createHash('sha256').update(data).digest('hex')
export function pack(out, build, manifest) {
  verify(manifest, build)
  // Use committed bytes from the verified revision, independent of local edits.
  const sources = Object.fromEntries(files.map(name => [
    name, execFileSync('git', ['show', manifest.sha + ':scripts/' + name], {encoding:'utf8'})
  ]))
  const bundle = gzipSync(JSON.stringify({version:'1.0',schema:2,manifest,files:sources}))
  save(out,bundle)
  return hash(bundle)
}
function check(dir,version) {
  const db=new DatabaseSync(join(dir,'commercial.db'),{readOnly:true})
  try {
    assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check,'ok')
    assert.equal(db.prepare('PRAGMA user_version').get().user_version,version)
    assert.equal(db.prepare('PRAGMA foreign_key_check').all().length,0)
    assert.equal(db.prepare('SELECT count(*) n FROM administrator WHERE length(digest)=32').get().n,1)
    for(const table of ['customers','organizations','entitlements','support'])
      db.prepare('SELECT * FROM '+table+' LIMIT 1').get()
    if(version===2) db.prepare('SELECT active FROM customers').get()
  } finally {db.close()}
}
function activate(root,dir,version) {
  check(dir,version)
  // Exercise the staged modules and TLS context without opening a listener.
  execFileSync(process.execPath,[join(dir,'distribution.mjs'),'health',root,dir],{timeout:10000})
  const temp=join(root,randomBytes(12).toString('hex'))
  save(temp,dir)
  renameSync(temp,join(root,'CURRENT'))
}
export const current=root=>readFileSync(join(root,'CURRENT'),'utf8')
export function install(root,cert,key,host) {
  const certificate=new X509Certificate(cert)
  assert.equal(certificate.checkHost(host,{wildcards:false}),host)
  assert(Date.parse(certificate.validFrom)<=Date.now() && Date.now()<Date.parse(certificate.validTo))
  assert(certificate.checkPrivateKey(createPrivateKey(key)))
  const fs=statfsSync(resolve(root,'..'))
  assert(fs.bavail*fs.bsize>=64*1024*1024 && Number(process.versions.node.split('.')[0])>=22)
  mkdirSync(root,{mode:0o700})
  const dir=join(resolve(root),'initial')
  mkdirSync(dir,{mode:0o700})
  save(join(root,'cert.pem'),cert)
  save(join(root,'key.pem'),key)
  for(const file of files) save(join(dir,file),readFileSync(new URL(file,import.meta.url)))
  const token=randomBytes(32).toString('base64url')
  const db=new DatabaseSync(join(dir,'commercial.db'))
  try {bootstrap(db,token)} finally {db.close()}
  save(join(root,'admin.token'),token)
  activate(root,dir,1)
}
export function upgrade(root,file,digest,probe=()=>true) {
  const bytes=readFileSync(file)
  assert.equal(hash(bytes),digest)
  const bundle=JSON.parse(gunzipSync(bytes,{maxOutputLength:1024*1024}))
  assert(bundle.version==='1.0' && bundle.schema===2)
  assert.equal(bundle.manifest.compatibility.schema,'026')
  assert.deepEqual(Object.keys(bundle.files).sort(),[...files].sort())
  for(const name of files) assert(typeof bundle.files[name]==='string' && bundle.files[name].length)
  const old=current(root)
  check(old,1)
  const dir=mkdtempSync(join(resolve(root),'release-'))
  for(const name of files) save(join(dir,name),bundle.files[name])
  const backup=join(dir,'before.db')
  const source=new DatabaseSync(join(old,'commercial.db'))
  try {source.prepare('VACUUM INTO ?').run(backup)} finally {source.close()}
  const target=join(dir,'commercial.db')
  copyFileSync(backup,target,constants.COPYFILE_EXCL)
  const db=new DatabaseSync(target)
  try {
    db.exec('BEGIN; ALTER TABLE customers ADD COLUMN active INTEGER NOT NULL DEFAULT 1; PRAGMA user_version=2; COMMIT')
  } finally {db.close()}
  save(join(dir,'previous'),old)
  assert.equal(probe(dir),true)
  activate(root,dir,2)
}
export function rollback(root) {
  activate(root,readFileSync(join(current(root),'previous'),'utf8'),1)
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  const [command,root,a,b,c]=process.argv.slice(2)
  switch(command) {
    case 'health': {
      const api=await import('./management.mjs')
      await import('./commercial.mjs')
      const service=api.server(a,root)
      await new Promise(done=>{service.once('close',done);service.close()})
      break
    }
    case 'install': install(root,readFileSync(a),readFileSync(b),c); break
    case 'pack': {
      const read = file => JSON.parse(readFileSync(file,'utf8'))
      console.log(pack(root,read(a),read(b)))
      break
    }
    case 'upgrade': upgrade(root,a,b); break
    case 'rollback': rollback(root); break
    case 'serve': {
      const dir=current(root)
      const api=await import(pathToFileURL(join(dir,'management.mjs')))
      api.server(dir,root).listen(8443,'127.0.0.1')
      break
    }
    default: throw Error('install DIR CERT KEY HOST | pack FILE BUILD_JSON MANIFEST_JSON | upgrade DIR FILE SHA256 | rollback DIR | serve DIR')
  }
}
