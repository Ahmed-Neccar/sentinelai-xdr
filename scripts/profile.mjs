import { coversSeats, coversRetention } from './commercial.mjs'

// Homogeneous nodes with pooled usable storage. All amounts in the same currency.
// EPS is fleet-wide. Stored bytes include index and replication overhead.
export function assessProfile(p) {
  const fields = ['devices', 'averageEps', 'peakEps', 'storedBytesPerEvent',
    'days', 'usableGBPerNode', 'sustainedEpsPerNode', 'nodeCostCents',
    'monthlySeatCents', 'hardwareBudgetCents', 'annualLicenseBudgetCents']
  for (const key of fields) {
    if (!Number.isSafeInteger(p[key]) || p[key] <= 0) throw new RangeError(key)
  }
  if (p.averageEps > p.peakEps) throw new RangeError('peakEps')
  if (!coversSeats(p.plan, p.devices)) throw new RangeError('plan')
  if (!coversRetention(p.plan,p.days)) throw new RangeError('days')
  const bytes = p.averageEps * 86400 * p.days * p.storedBytesPerEvent
  const nodeBytes = p.usableGBPerNode * 1e9
  const storageNodes = Math.ceil(bytes / nodeBytes)
  const throughputNodes = Math.ceil(p.peakEps / p.sustainedEpsPerNode)
  const nodes = Math.max(storageNodes, throughputNodes)
  const hardwareCents = nodes * p.nodeCostCents
  const annualLicenseCents = p.devices * p.monthlySeatCents * 12
  const firstYearCents = hardwareCents + annualLicenseCents
  if (![bytes, nodeBytes, firstYearCents].every(Number.isSafeInteger))
    throw new RangeError('unsafe total')
  return { bytes, storageNodes, throughputNodes, nodes, hardwareCents,
    annualLicenseCents, firstYearCents,
    hardwareFits: hardwareCents <= p.hardwareBudgetCents,
    licenseFits: annualLicenseCents <= p.annualLicenseBudgetCents,
    customerValidation: 'pending' }
}

// Pooled worker capacity after one node fails. Database hosts are costed separately.
export function assessResilience(profile, databaseHostCents) {
  if (!Number.isSafeInteger(databaseHostCents) || databaseHostCents <= 0)
    throw new RangeError('databaseHostCents')
  const base = assessProfile(profile)
  const workers = base.nodes + 1
  const hardwareCents = workers * profile.nodeCostCents + 3 * databaseHostCents
  const firstYearCents = hardwareCents + base.annualLicenseCents
  if (!Number.isSafeInteger(firstYearCents)) throw new RangeError('unsafe total')
  return { workers, databaseHosts: 3, hardwareCents, firstYearCents,
    hardwareShortfallCents: Math.max(0, hardwareCents - profile.hardwareBudgetCents),
    licenseShortfallCents: Math.max(0, base.annualLicenseCents - profile.annualLicenseBudgetCents),
    customerValidation: 'pending' }
}
