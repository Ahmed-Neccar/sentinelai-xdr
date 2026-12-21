const test = require('node:test')
const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const fs = require('node:fs')
const {inventory,assess,build,sign,verify} = require('./c4_release.cjs')
const {route} = require('./c4_incident.cjs')

test('locked inputs and unique component references',()=>{
  const bom = inventory()
  const refs = bom.components.map(c=>c['bom-ref'])
  assert.equal(new Set(refs).size,refs.length)
  for (const prefix of ['backend/requirements.lock','backend/requirements-ml.txt','sensor/','node_modules/'])
    assert.ok(refs.some(r=>r.startsWith(prefix)))
  assert.deepEqual(bom,JSON.parse(fs.readFileSync('scripts/c4_sbom.json')))
})
test('17 synthetic upgrade decisions and stale input rejection',()=>{
  const components = Array.from({length:17},(_,i)=>({'bom-ref':String(i),version:'1.2.3'}))
  const rows = components.map((c,i)=>({ref:c['bom-ref'],target:['2.0.0','1.3.0','1.2.4'][i%3]}))
  assert.deepEqual(assess(rows,{components}).slice(0,3).map(r=>r.change),['major','minor','patch'])
  assert.throws(()=>assess(rows.slice(1),{components}))
  rows[0].target='1.2.2'
  assert.throws(()=>assess(rows,{components}))
})
test('stable build, pinned source and trust, tampering',()=>{
  const commit='a'.repeat(40), a=Buffer.from('a'), b=Buffer.from('b')
  const bytes=build(commit,{a,b})
  assert.deepEqual(bytes,build(commit,{b,a}))
  const keys=crypto.generateKeyPairSync('ed25519')
  const sig=sign(bytes,keys.privateKey)
  assert.ok(verify(bytes,sig,keys.publicKey,commit))
  assert.ok(!verify(bytes,sig,keys.publicKey,'b'.repeat(40)))
  assert.ok(!verify(bytes,sig,crypto.generateKeyPairSync('ed25519').publicKey,commit))
  bytes[1]^=1
  assert.ok(!verify(bytes,sig,keys.publicKey,commit))
})
test('synthetic offline package rejects signed content with a stale source hash',()=>{
  const commit='c'.repeat(40)
  const {privateKey,publicKey}=crypto.generateKeyPairSync('ed25519')
  const bytes=build(commit,{
    'backend/app/example.py':Buffer.from('backend'),
    'sensor/example.py':Buffer.from('sensor'),
    'frontend/src/example.ts':Buffer.from('frontend')
  })
  assert.ok(verify(bytes,sign(bytes,privateKey),publicKey,commit))
  const pkg=JSON.parse(bytes)
  assert.equal(pkg.entries.length,3)
  pkg.entries[2].data=Buffer.from('changed').toString('base64')
  const changed=Buffer.from(JSON.stringify(pkg))
  assert.equal(verify(changed,sign(changed,privateKey),publicKey,commit),false)
})
test('historical offline package verifies only for its pinned revision',()=>{
  const read=ext=>fs.readFileSync('scripts/c4_inputs.'+ext)
  const bytes=read('json')
  const commit=require('node:child_process').execFileSync('git',['rev-parse','HEAD']).toString().trim()
  const pinned='5c6d18447978f45da435242298e7617817030626'
  const signature=read('sig'), key=crypto.createPublicKey(read('pub'))
  assert.ok(verify(bytes,signature,key,pinned))
  assert.equal(verify(bytes,signature,key,commit),commit===pinned)
  for(const prefix of ['backend/app/','sensor/','frontend/src/'])
    assert.ok(JSON.parse(bytes).entries.some(e=>e.path.startsWith(prefix)))
})
test('private intake, escalation, UTC deadlines and redaction',()=>{
  const report={id:'SIM-1',active:false,received:'2026-12-31T23:00:00Z',details:'synthetic-private'}
  for(const [i,h] of [24,72,720,2160].entries()){
    const result=route({...report,impact:'P'+(i+1)})
    assert.equal(Date.parse(result.fixBy)-Date.parse(report.received),h*3600000)
    assert.equal(result.channel,'private-security-intake')
    assert.ok(!JSON.stringify(result).includes(report.details))
  }
  const urgent=route({...report,impact:'P4',active:true})
  assert.equal(urgent.acknowledgeBy,'2027-01-01T00:00:00.000Z')
  assert.equal(urgent.nextUpdate,'2027-01-01T03:00:00.000Z')
  assert.throws(()=>route({...report,impact:'P5'}))
})
