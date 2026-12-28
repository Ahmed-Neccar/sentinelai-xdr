import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { SensorControl } from './App'
import { api, sensorControl } from './services/http'

vi.mock('./services/http', async importOriginal => {
  const actual = await importOriginal<typeof import('./services/http')>()
  return { ...actual, api: vi.fn(), sensorControl: vi.fn() }
})
afterEach(() => { cleanup(); vi.resetAllMocks() })

const user = {
  id: 'synthetic-analyst', organization_id: 'synthetic-org', email: 'analyst@example.test',
  full_name: 'Synthetic analyst', roles: ['analyst'], is_active: true,
}
const controller = {
  host_name: 'synthetic-host', sensor_id: 'synthetic-sensor', running: false,
}
const row = {
  id: 'synthetic-job', sensor_id: controller.sensor_id, source_name: 'synthetic-host-live-sensor',
  host_name: controller.host_name, state: 'stale', last_heartbeat_at: '2026-12-28T12:01:00Z',
  started_at: '2026-12-28T11:59:00Z', stats: {}, capabilities: [],
}

async function open(rows: Record<string, unknown>[]) {
  vi.mocked(sensorControl).mockImplementation(async path => {
    if (path === '/status') return controller as never
    if (path === '/interfaces') return {
      items: [{ capture_interface: 'synthetic-adapter', display_name: 'Test adapter', addresses: [] }],
    } as never
    throw Error('No real controller actions allowed in this fixture')
  })
  vi.mocked(api).mockResolvedValue(rows)
  render(<SensorControl user={user} setError={vi.fn()}/>)
  await waitFor(() => expect((screen.getByRole('combobox') as HTMLSelectElement).value)
    .toBe('synthetic-adapter'))
  return screen.getByRole('button', { name: 'Start sensor' }) as HTMLButtonElement
}

it('keeps receipt stale while the authoritative future-session start fence is active', async () => {
  const button = await open([{ ...row, start_blocked: true }])
  expect(screen.getByText('Signal delayed')).toBeTruthy()
  expect(button.disabled).toBe(true)
  expect(screen.getByText(/ahead of server time/)).toBeTruthy()
  fireEvent.click(button)
  expect(vi.mocked(sensorControl).mock.calls.some(([path]) => path === '/capture/start')).toBe(false)
})

it('retains the online guard with no new hint (older API)', async () => {
  const button = await open([{ ...row, state: 'online' }])
  expect(button.disabled).toBe(true)
  expect(screen.getByText(/already online/)).toBeTruthy()
})

it.each([
  { ...row, start_blocked: false },
  { ...row, state: 'stopped', start_blocked: false },
  { ...row, sensor_id: 'other', source_name: 'other-host-live-sensor', start_blocked: true },
])('does not invent a block for a stale, stopped or unrelated session %j', async session => {
  const button = await open([session])
  expect(button.disabled).toBe(false)
  expect(screen.queryByText(/ahead of server time/)).toBeNull()
})

it('does not infer Windows from an unnamed network-only session', async () => {
  await open([{ ...row, host_name: null, capabilities: ['network.headers'] }])
  expect(screen.getByText(/Sensor session \(host name not reported\)/)).toBeTruthy()
  expect(screen.queryByText(/Windows host sensor session/)).toBeNull()
  expect(screen.getByText('network.headers')).toBeTruthy()
})
