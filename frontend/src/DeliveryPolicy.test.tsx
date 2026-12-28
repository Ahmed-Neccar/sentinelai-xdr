import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import DeliveryPolicy, { type ManagedSensor } from './DeliveryPolicy'
import { SensorContact } from './features/sensors/SensorContact'

afterEach(cleanup)

const now = Date.parse('2026-12-01T12:00:00Z')
const sensor: ManagedSensor = {
  sensor_id: 'synthetic-sensor',
  status: 'active',
  policy_revision: 'synthetic-revision',
  policy_applied_at: null,
  delivery_policy: { sensor_id: 'synthetic-sensor', batch_size: 7, flush_seconds: 3 },
}
const reload = () => {}

it.each([null, 'invalid'])('does not treat assignment or invalid ACK %s as device confirmation', applied => {
  render(<DeliveryPolicy sensor={{ ...sensor, policy_applied_at: applied }} tr={false} reload={reload}/>)
  expect(screen.getByText(/Awaiting device/)).toBeTruthy()
  expect(screen.queryByText(/Device confirmed/)).toBeNull()
})

it('distinguishes a historical ACK from current sensor contact', () => {
  const past = new Date(now - 90_000).toISOString()
  const view = render(<>
    <SensorContact sensor={{ status: 'active', last_seen_at: past }} now={now} language="en"/>
    <DeliveryPolicy sensor={{ ...sensor, policy_applied_at: past }} tr={false} reload={reload}/>
  </>)
  expect(screen.getByText('Signal delayed')).toBeTruthy()
  expect(screen.getByText(/Device confirmed/)).toBeTruthy()
  expect(screen.queryByText('Current')).toBeNull()
  // The replacement session reset is rendered as unconfirmed, even with current contact.
  view.rerender(<>
    <SensorContact sensor={{ status: 'active', last_seen_at: new Date(now).toISOString() }} now={now} language="en"/>
    <DeliveryPolicy sensor={sensor} tr={false} reload={reload}/>
  </>)
  expect(screen.getByText('Current')).toBeTruthy()
  expect(screen.getByText(/Awaiting device/)).toBeTruthy()
  expect(screen.queryByText(/Device confirmed/)).toBeNull()
})
