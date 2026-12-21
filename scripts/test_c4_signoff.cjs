const test = require('node:test')
const assert = require('node:assert/strict')
const { generateKeyPairSync } = require('node:crypto')
const { sign } = require('./c4_release.cjs')
const { check, decisionBytes } = require('./c4_signoff.cjs')
const commit = 'a'.repeat(40)
const snapshot = {complete:true, total:1, open:[{id:1, priority:'P3'}]}
const keys = {}, signatures = {}
for (const role of ['release', 'commercial']) {
  const pair = generateKeyPairSync('ed25519')
  keys[role] = pair.publicKey
  signatures[role] = sign(decisionBytes(commit, snapshot), pair.privateKey)
}
test('signed decision and commercial approval', () => {
  assert.equal(check(commit, snapshot, keys, signatures), 'VERIFIED')
})
for (const priority of ['P1','P2',null]) {
  test('block priority ' + priority, () => {
    const data = {...snapshot, open:[{id:1, priority}]}
    assert.equal(check(commit, data, keys, signatures), 'HIGH_OR_UNKNOWN')
  })
}
test('partial export', () => {
  assert.equal(check(commit, {...snapshot,total:2}, keys, signatures), 'INCOMPLETE')
})
test('missing approval and changed evidence', () => {
  assert.equal(check(commit,snapshot,keys,{release:signatures.release}), 'MISSING_OR_INVALID_commercial')
  assert.equal(check('b'.repeat(40),snapshot,keys,signatures), 'MISSING_OR_INVALID_release')
  assert.equal(check(commit,{...snapshot,open:[],total:0},keys,signatures), 'MISSING_OR_INVALID_release')
})
