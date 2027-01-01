/** Use the same count and bucket checks on screen and in downloads.
 * Some older responses omit the distribution; validate it whenever present.
 */
export function count(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : undefined
}

export function consistentSummary(summary: Record<string, unknown>): boolean {
  if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return false
  const distribution = summary.severity_distribution
  if (distribution === undefined) return true
  if (!distribution || typeof distribution !== 'object' || Array.isArray(distribution)) return false
  let total = 0
  for (const bucket of Object.values(distribution)) {
    const size = count(bucket)
    if (size === undefined) return false
    total += size
  }
  return total === count(summary.detection_count)
}
