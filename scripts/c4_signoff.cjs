const { verify } = require('node:crypto')

// The coordinator supplies the current complete open-issue export and
// independently trusted public keys. Never accept keys from the export.
function decisionBytes(commit, snapshot) {
  return Buffer.from(JSON.stringify({
    product: 'SentinelAI Commercial v1.0', commit, snapshot,
    decision: 'GO', commercial: 'APPROVED'
  }))
}

function check(commit, snapshot, keys, signatures) {
  if (typeof commit !== 'string' || !/^[a-f0-9]{40}$/.test(commit) ||
      snapshot?.complete !== true || !Array.isArray(snapshot.open) ||
      snapshot.total !== snapshot.open.length) return 'INCOMPLETE'
  const seen = new Set()
  for (const row of snapshot.open) {
    if (!Number.isSafeInteger(row?.id) || row.id < 1 || seen.has(row.id))
      return 'INCOMPLETE'
    seen.add(row.id)
    if (!['P3', 'P4'].includes(row.priority)) return 'HIGH_OR_UNKNOWN'
  }
  const bytes = decisionBytes(commit, snapshot)
  for (const role of ['release', 'commercial']) {
    const key = keys?.[role]
    const sig = signatures?.[role]
    if (key?.type !== 'public' || key.asymmetricKeyType !== 'ed25519' ||
        !Buffer.isBuffer(sig) || !verify(null, bytes, key, sig)) return 'MISSING_OR_INVALID_' + role
  }
  return 'VERIFIED'
}

module.exports = { decisionBytes, check }
