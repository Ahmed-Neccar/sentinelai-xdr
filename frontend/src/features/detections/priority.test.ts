import { expect, it } from 'vitest'
import { prioritize } from './priority'

it('uses severity before recency without changing the default order', () => {
  const rows = [
    { severity:'low', created_at:'2026-01-04' },
    { severity:'critical', created_at:'2026-01-02' },
    { severity:'CRITICAL', created_at:'2026-01-03' },
  ]
  expect(prioritize(rows)).toEqual([rows[2], rows[1], rows[0]])
  expect(rows[0].severity).toBe('low')
})

it('preserves ties and places invalid dates after dated findings', () => {
  const rows = [
    { id:1, severity:'high', created_at:'invalid' },
    { id:2, severity:'high' },
    { id:3, severity:'high', created_at:'2026-01-01' },
    { id:4, severity:'unknown' },
  ]
  expect(prioritize(rows).map(row=>row.id)).toEqual([3,1,2,4])
})
