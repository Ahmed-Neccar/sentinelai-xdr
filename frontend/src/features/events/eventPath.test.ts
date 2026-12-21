import { expect, it } from 'vitest'
import { eventPath } from './eventPath'

it('preserves the unfiltered request', () => {
  expect(eventPath('', 'all')).toBe('/events?page_size=100')
})

it.each([['1h', 1], ['24h', 24], ['7d', 168]] as const)('sends a rolling UTC window for %s', (range, hours) => {
  const now = Date.parse('2026-03-29T03:30:00+02:00')
  const host = 'lab & demo+1'
  const params = new URL(eventPath(host, range, now), 'https://example.test').searchParams
  expect(params.get('host_id')).toBe(host)
  expect(params.get('to')).toBe('2026-03-29T01:30:00.000Z')
  expect(Date.parse(params.get('from')!)).toBe(now - hours * 3600000)
})
