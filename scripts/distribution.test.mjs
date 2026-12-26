import test from 'node:test'
import {candidate} from './candidate.mjs'
import {gunzipSync} from 'node:zlib'
import {existsSync} from 'node:fs'
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {DatabaseSync} from 'node:sqlite'
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs'
import {join,resolve} from 'node:path'
import {tmpdir} from 'node:os'
import {current,upgrade,rollback,pack,install} from './distribution.mjs'
import {handle,server} from './management.mjs'

// Generate disposable TLS material without requiring PowerShell in Linux CI.
function testCertificate() {
  const dir=mkdtempSync(join(tmpdir(),'sentinel-tls-'))
  try {
    execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes',
      '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
      '-days','1','-keyout',join(dir,'key'),'-out',join(dir,'cert')],{stdio:'ignore'})
    return ['cert','key'].map(name=>readFileSync(join(dir,name),'utf8'))
  } finally {rmSync(dir,{recursive:true,force:true})}
}
const [cert,key]=process.platform !== 'win32' ? testCertificate() : execFileSync('pwsh',['-NoProfile','-Command',`
$r=[System.Security.Cryptography.RSA]::Create(2048)
$q=[System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=localhost",$r,"SHA256",[System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$c=$q.CreateSelfSigned([DateTimeOffset]::Now.AddMinutes(-1),[DateTimeOffset]::Now.AddDays(1))
$c.ExportCertificatePem()
"---split---"
$r.ExportPkcs8PrivateKeyPem()
`],{encoding:'utf8'}).split('---split---').map(x=>x.trim())
function setup(t) {
  const tmp=mkdtempSync(resolve('.dist-test-'))
  t.after(()=>rmSync(tmp,{recursive:true,force:true}))
  const root=join(tmp,'site')
  writeFileSync(join(tmp,'cert'),cert)
  writeFileSync(join(tmp,'key'),key)
  execFileSync(process.execPath,['scripts/distribution.mjs','install',root,join(tmp,'cert'),join(tmp,'key'),'localhost'])
  return root
}
test('C1-23 TLS and unique admin',async t=>{
  const root=setup(t)
  assert.throws(()=>install(root+'bad',cert,key,'wrong.test'))
  assert.throws(()=>install(root,cert,key,'localhost'))
  const s=server(current(root),root)
  assert(!s.listening)
  await new Promise(done=>{s.once('close',done);s.close()})
  const db=new DatabaseSync(join(current(root),'commercial.db'))
  try {
    assert.equal(db.prepare('SELECT length(digest) n FROM administrator').get().n,32)
  } finally {db.close()}
})
test('C1-22 multi-customer API',t=>{
  const root=setup(t)
  const db=new DatabaseSync(join(current(root),'commercial.db'))
  const auth='Bearer '+readFileSync(join(root,'admin.token'),'utf8')
  const call=(path,data,token=auth)=>handle(db,data===null?'DELETE':data?'PUT':'GET',
    '/api/v1/commercial/'+path,token,JSON.stringify(data))
  try {
    assert.equal(call('customers',undefined,'Bearer '+'x'.repeat(43))[0],401)
    for(const id of ['a','b']) assert.equal(call('customers/'+id,{name:id})[0],200)
    assert.equal(call('customers')[1].length,2)
    assert.equal(call('organizations/o',{name:'org',customer:'a'})[0],200)
    assert.equal(call('organizations/o',{name:'org',customer:'b'})[0],409)
    assert.equal(call('organizations/o')[1].customer,'a')
    assert.equal(call('support/b',{tier:'priority'})[0],200)
    assert.equal(call('support/a')[0],404)
    assert.equal(call('entitlements/o',{plan:'Starter',seats:51})[0],422)
    assert.equal(call('entitlements/o',{plan:'Starter',seats:50})[0],200)
    assert.equal(call('customers/a',null)[0],409)
    assert.equal(call('support/b',null)[0],204)
  } finally {db.close()}
})
test('C1-24 staged migration, health failure and rollback',t=>{
  const root=setup(t), old=current(root), file=join(root,'release.gz')
  const sha = execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).trim()
  const build = Object.fromEntries(['backend','frontend','postgres','redis','nginx','prometheus']
    .map((name,i)=>[name,{sha,digest:'sha256:'+String(i+1).repeat(64)}]))
  const manifest = candidate(build)
  assert.throws(()=>pack(file))
  assert.throws(()=>pack(file,build,{...manifest,locks:{}}))
  assert.throws(()=>pack(file,build,{...manifest,sha:'0'.repeat(40)}))
  assert.throws(()=>pack(file,{...build,redis:{sha,digest:'latest'}},manifest))
  assert.equal(existsSync(file),false)
  const digest=pack(file,build,manifest)
  const bundle=JSON.parse(gunzipSync(readFileSync(file)))
  assert.deepEqual(bundle.manifest,manifest)
  assert.equal(bundle.files['management.mjs'],
    execFileSync('git',['show',sha+':scripts/management.mjs'],{encoding:'utf8'}))
  const db=new DatabaseSync(join(old,'commercial.db'))
  db.exec("INSERT INTO customers VALUES ('a','Alpha')")
  db.close()
  assert.throws(()=>upgrade(root,file,'invalid'))
  assert.throws(()=>upgrade(root,file,digest,()=>false))
  assert.equal(current(root),old)
  upgrade(root,file,digest)
  for(const [name,v] of [['before.db',1],['commercial.db',2]]) {
    const copy=new DatabaseSync(join(current(root),name),{readOnly:true})
    try {
      assert.equal(copy.prepare('PRAGMA user_version').get().user_version,v)
      assert.equal(copy.prepare('SELECT name FROM customers').get().name,'Alpha')
    } finally {copy.close()}
  }
  rollback(root)
  assert.equal(current(root),old)
})

