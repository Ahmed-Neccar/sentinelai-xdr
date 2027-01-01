const test = require('node:test')
const assert = require('node:assert/strict')
const {createHash, generateKeyPairSync, sign} = require('node:crypto')
const {execFileSync} = require('node:child_process')
const {mkdtempSync, writeFileSync, rmSync} = require('node:fs')
const {tmpdir} = require('node:os')
const {join} = require('node:path')
const {marker, check} = require('./verify_release.cjs')
const {publicKey, privateKey} = generateKeyPairSync('ed25519')
const key = publicKey.export({type:'spki',format:'pem'})
const fingerprint = createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex')
const hashes = ['a'.repeat(40), 'b'.repeat(40), ...['c','d','e'].map(c=>c.repeat(64))]
const bytes = marker(...hashes)
const signature = sign(null, bytes, privateKey)

test('verify against a separately pinned public key', () => {
  check(bytes, signature, key, fingerprint)
  assert.throws(()=>check(bytes, signature, key, 'a'.repeat(64)), /untrusted signer/)
  assert.throws(()=>check(bytes, signature.subarray(1), key, fingerprint))
})
test('each input is bound to the detached signature', () => {
  hashes.forEach((hash,i)=>{
    const wrong = [...hashes]
    wrong[i] = 'f'.repeat(hash.length)
    assert.throws(()=>check(marker(...wrong), signature, key, fingerprint), /signature mismatch/)
  })
})
test('CLI checks actual file bytes, including changed notices', t => {
  const root = mkdtempSync(join(tmpdir(),'lab-receipt-'))
  t.after(()=>rmSync(root,{recursive:true,force:true}))
  const write = (p,b) => writeFileSync(join(root,p),b)
  const args = [...hashes.slice(0,2),'synthetic','inventory','notice']
  const cli = (...a)=>execFileSync(process.execPath,[require.resolve('./verify_release.cjs'),...a],
    {cwd:root,stdio:'pipe'})
  for(const f of args.slice(2)) write(f,'sample-' + f)
  write('public',key)
  write('signature',sign(null,cli('receipt',...args),privateKey))
  const verify = ()=>cli('verify',...args,'public',fingerprint,'signature')
  assert.match(String(verify()),/Verified release receipt only/)
  write('notice','changed')
  assert.throws(verify)
})
