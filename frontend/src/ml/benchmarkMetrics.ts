/** Older summaries only contain FP and the four ratios. Never infer a count
 * from a rounded ratio. Where a matrix is supplied it must reconcile in full.
 */
type Rates = { precision: number; recall: number; f1: number; fpr: number; fp: number }
export type Metric = Rates & { tp?: number; fn?: number; tn?: number }
export const count = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 0

const matches = (reported: number, expected: number) =>
  Math.abs(reported - expected) <= Math.max(1e-12, 1e-9 * Math.max(reported, expected))

export function comparableCounts(rows: Record<string, unknown>[], entities: number): boolean {
  if (rows.every(row => !('tp' in row || 'fn' in row || 'tn' in row))) return true
  let positives: number | undefined
  for (const row of rows) {
    const {tp, fp, fn, tn, precision, recall, f1, fpr} = row
    if (!count(tp) || !count(fp) || !count(fn) || !count(tn)
        || tp + fp + fn + tn !== entities || !entities
        || !(tp + fp) || !(tp + fn) || !(tn + fp)) return false
    if (positives !== undefined && positives !== tp + fn) return false
    positives = tp + fn
    if (typeof precision !== 'number' || !matches(precision, tp / (tp + fp))
        || typeof recall !== 'number' || !matches(recall, tp / positives)
        || typeof f1 !== 'number' || !matches(f1, 2 * tp / (2 * tp + fp + fn))
        || typeof fpr !== 'number' || !matches(fpr, fp / (fp + tn))) return false
  }
  return true
}
