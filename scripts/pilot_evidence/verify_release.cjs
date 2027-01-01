// Optional offline check of a release authority's detached Ed25519 signature.
// Only pre-approved public verification material belongs here. No activation or installation.
const {createHash, createPublicKey, verify} = require('node:crypto')
const {createReadStream, readFileSync, lstatSync} = require('node:fs')
const assert = require('node:assert/strict')

function marker(revision, tree, packageHash, sbomHash, noticesHash) {
  for (const id of [revision, tree]) assert.match(id, /^[a-f0-9]{40}$/)
  for (const id of [packageHash, sbomHash, noticesHash]) assert.match(id, /^[a-f0-9]{64}$/)
  return Buffer.from(['SentinelAI XDR v3 distribution receipt', revision, tree,
    packageHash, sbomHash, noticesHash, ''].join('\n'), 'utf8')
}

function check(bytes, signature, publicPem, expectedFingerprint) {
  assert.match(expectedFingerprint, /^[a-f0-9]{64}$/)
  assert.match(publicPem, /^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*$/)
  const key = createPublicKey(publicPem)
  assert.equal(key.asymmetricKeyType, 'ed25519')
  const actual = createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex')
  assert.ok(actual === expectedFingerprint, 'untrusted signer')
  assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null,bytes,key,signature),
    'signature mismatch')
}

async function hash(path) {
  const info = lstatSync(path)
  assert.ok(info.isFile() && info.size > 0)
  const h = createHash('sha256')
  for await (const chunk of createReadStream(path)) h.update(chunk)
  return h.digest('hex')
}

async function main(args) {
  const [mode, revision, tree, file, sbom, notices, pub, fingerprint, sig] = args
  if (!((mode === 'receipt' && args.length === 6) || (mode === 'verify' && args.length === 9))) {
    throw Error('receipt SHA TREE PACKAGE SBOM NOTICE | verify SHA TREE PACKAGE SBOM NOTICE PUBLIC_PEM TRUSTED_FINGERPRINT SIGNATURE')
  }
  const value = marker(revision, tree, ...await Promise.all([file, sbom, notices].map(hash)))
  if (mode === 'receipt') {
    process.stdout.write(value)
    return
  }
  assert.ok(lstatSync(sig).isFile() && lstatSync(sig).size === 64)
  assert.ok(lstatSync(pub).isFile() && lstatSync(pub).size < 4096)
  check(value, readFileSync(sig), readFileSync(pub, 'utf8'), fingerprint)
  console.log('Verified release receipt only. Legal, security and customer decisions remain separate.')
}

if (require.main === module) main(process.argv.slice(2)).catch(() => {
  console.error('Release receipt verification incomplete or failed. HOLD')
  process.exitCode = 1
})
module.exports = {marker, check}
