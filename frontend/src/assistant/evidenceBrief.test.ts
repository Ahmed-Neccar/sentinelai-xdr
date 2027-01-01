import { expect, it } from 'vitest'
import { evidenceBrief } from './evidenceBrief'

const rows = [
  {severity: 'high', host_id: 'A'},
  {severity: 'critical', host_id: null},
  {severity: 'low', host_id: 'A'}
]

it('keeps source order for equal priority and distinguishes missing answers and empty rows', () => {
  expect(evidenceBrief([])).toBeUndefined()
  expect(evidenceBrief(rows)?.cited).toBeUndefined()
  expect(evidenceBrief(rows.slice(2))?.priority).toBe(-1)
  expect(evidenceBrief([rows[0], rows[0]])?.priority).toBe(0)
  expect(evidenceBrief([...rows, rows[1]])?.priority).toBe(1)
})

it('counts distinct cited rows regardless of repetition, grouping and order', () => {
  expect(evidenceBrief(rows, '[3, 1] [1]')).toEqual({
    high: 1, critical: 1, hosts: 1, missing: 1, priority: 1, cited: 2, uncitedPriority: 1
  })
})

it.each(['[4]', '[1,]', '[01]', '[0]', '[1] [2', '[1] [x]'])('rejects invalid references %s', answer => {
  expect(() => evidenceBrief(rows, answer)).toThrow()
})

it('requires every cited device to have a host identifier in relationship reports', () => {
  expect(() => evidenceBrief(rows, '[1, 2]', true)).toThrow()
  expect(evidenceBrief(rows, '[1, 3]', true)?.cited).toBe(2)
})
