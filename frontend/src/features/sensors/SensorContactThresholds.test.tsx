import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import DeliveryPolicy from '../../DeliveryPolicy'
import { isSensorOnline } from '../../services/sensors'
import { SensorContact, hasCurrentContact } from './SensorContact'

afterEach(cleanup)

const now = Date.parse('2026-01-15T12:00:00Z')
const stamp = (age: number) => new Date(now - age * 1000).toISOString()

it.each([
  [29, true, true], [30, true, true], [31, false, true],
  [44, false, true], [45, false, true], [46, false, false],
  [-1, false, false], [-60, false, false], [-61, false, false], [-3600, false, false],
] as const)('separates registry contact from action eligibility at %ss', (age, contact, eligible) => {
  const sensor = { status: 'active', last_seen_at: stamp(age) }
  expect(hasCurrentContact(sensor, now)).toBe(contact)
  expect(isSensorOnline(sensor, now)).toBe(eligible)
  render(<SensorContact sensor={sensor} now={now} language="en"/>)
  expect(screen.getByText(age < 0 ? 'Contact time unavailable'
    : contact ? 'Current' : 'Signal delayed')).toBeTruthy()
})

it.each([null, undefined, 'invalid'])('fails closed for missing or invalid contact %s', last_seen_at => {
  const sensor = { status: 'active', last_seen_at }
  expect(hasCurrentContact(sensor, now)).toBe(false)
  expect(isSensorOnline(sensor, now)).toBe(false)
})

it('honors the API offline or unverified state even with a recent timestamp', () => {
  const sensor = { status: 'active', last_seen_at: stamp(1), connection: 'offline' as const }
  expect(hasCurrentContact(sensor, now)).toBe(false)
  render(<SensorContact sensor={sensor} now={now} language="en"/>)
  expect(screen.getByText('Signal delayed')).toBeTruthy()
  const unverified = { ...sensor, connection: 'online' as const, identity_verified: false }
  expect(hasCurrentContact(unverified, now)).toBe(false)
})

it('does not suggest current contact when access is revoked and no timestamp exists', () => {
  const sensor = { status: 'revoked', last_seen_at: null }
  expect(hasCurrentContact(sensor, now)).toBe(false)
  render(<SensorContact sensor={sensor} now={now} language="en"/>)
  expect(screen.getByText('Access revoked')).toBeTruthy()
})

const policy = {
  sensor_id: 'synthetic-sensor',
  status: 'active',
  identity_verified: true,
  policy_revision: 'synthetic-revision',
  delivery_policy: { sensor_id: 'synthetic-sensor', batch_size: 5, flush_seconds: 3 },
}
const reload = () => {}

it('keeps a past ACK historical when contact is stale and clears it for replacement', () => {
  const view = render(<>
    <SensorContact sensor={{status: 'active', last_seen_at: stamp(46)}} now={now} language="en"/>
    <DeliveryPolicy sensor={{...policy, policy_applied_at: stamp(100)}} now={now} tr={false} reload={reload}/>
  </>)
  expect(screen.getByText('Signal delayed')).toBeTruthy()
  expect(screen.getByText(/Device confirmed/)).toBeTruthy()
  view.rerender(<>
    <SensorContact sensor={{status: 'active', last_seen_at: stamp(1)}} now={now} language="en"/>
    <DeliveryPolicy sensor={{...policy, policy_applied_at: null}} now={now} tr={false} reload={reload}/>
  </>)
  expect(screen.getByText('Current')).toBeTruthy()
  expect(screen.getByText(/Awaiting device/)).toBeTruthy()
  expect(screen.queryByText(/Device confirmed/)).toBeNull()
})

it.each([
  { policy_applied_at: stamp(-1) },
  { policy_applied_at: 'invalid' },
  { policy_applied_at: stamp(1), identity_verified: false },
  { policy_applied_at: stamp(1), delivery_policy: {...policy.delivery_policy, sensor_id: 'other'} },
])('does not claim application with invalid receipt %j', override => {
  render(<DeliveryPolicy sensor={{...policy, ...override}} now={now} tr={false} reload={reload}/>)
  expect(screen.getByText(/Awaiting device/)).toBeTruthy()
  expect(screen.queryByText(/Device confirmed/)).toBeNull()
})
