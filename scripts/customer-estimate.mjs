import {readFileSync} from 'node:fs'
import {pathToFileURL} from 'node:url'
import {assessProfile, assessResilience} from './profile.mjs'

// Read aggregate figures only. The tool never approves a customer deployment.
export function estimate(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw Error('profile required')
  const allowed = new Set([
    'plan', 'devices', 'averageEps', 'peakEps', 'storedBytesPerEvent', 'days', 'usableGBPerNode',
    'sustainedEpsPerNode', 'nodeCostCents', 'monthlySeatCents', 'hardwareBudgetCents',
    'annualLicenseBudgetCents', 'databaseHostCents', 'currency'
  ])
  if (Object.keys(input).some(k => !allowed.has(k))) throw Error('Unexpected profile fields')
  if (typeof input.currency !== 'string' || !/^[A-Z]{3}$/.test(input.currency))
    throw Error('Three-letter currency required')
  return {
    currency: input.currency,
    baseline: assessProfile(input),
    resilient: assessResilience(input, input.databaseHostCents),
    customerValidation: 'pending'
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const report = estimate(JSON.parse(readFileSync(process.argv[2], 'utf8').replace(/^\uFEFF/, '')))
    console.log(JSON.stringify(report, null, 2))
  } catch {
    console.error('Invalid profile. Check aggregate fields and integer amounts in minor units.')
    process.exitCode = 2
  }
}
