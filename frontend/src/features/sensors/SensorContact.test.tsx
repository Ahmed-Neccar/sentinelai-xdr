import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import { SensorContact } from './SensorContact'

afterEach(cleanup)

const now = Date.parse('2026-01-01T12:00:00Z')
it.each([
  [null, 'No contact recorded', 'Bağlantı kaydı yok'],
  ['invalid', 'Contact time unavailable', 'Bağlantı zamanı bilinmiyor'],
  ['2026-01-01T12:01:00Z', 'Contact time unavailable', 'Bağlantı zamanı bilinmiyor'],
  ['2026-01-01T11:59:15Z', 'Current', 'Güncel'],
  ['2026-01-01T11:59:14Z', 'Signal delayed', 'Sinyal gecikti'],
] as const)('explains contact time %s in both languages', (last_seen_at, en, tr) => {
  const sensor = { status: 'active', last_seen_at }
  const view = render(<SensorContact sensor={sensor} now={now} language="en" />)
  expect(screen.getByText(en)).toBeTruthy()
  view.rerender(<SensorContact sensor={sensor} now={now} language="tr" />)
  expect(screen.getByText(tr)).toBeTruthy()
})

it('keeps the timestamp without suggesting revoked access is current', () => {
  const sensor = { status: 'revoked', last_seen_at: new Date(now).toISOString() }
  render(<SensorContact sensor={sensor} now={now} language="en" />)
  expect(screen.getByText('Access revoked')).toBeTruthy()
  expect(screen.getByRole('time').getAttribute('datetime')).toBe(sensor.last_seen_at)
})
