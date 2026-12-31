import { act, cleanup, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import SystemHealth from './SystemHealth'

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

const healthy = {
  generated_at: '2026-11-14T10:01:00Z',
  sensors: { online: 2, silent: [] },
  connectors: [
    { name: 'azure-prod', provider: 'azure_activity', status: 'healthy', healthy: true, enabled: true, last_success_at: '2026-11-14T10:00:00Z', last_error: null },
  ],
  notifications: { enabled_channels: 1, pending: 0, failed_24h: 0 },
}

describe('SystemHealth', () => {
  it('says everything is normal when nothing is wrong', async () => {
    const api = vi.fn().mockResolvedValue(healthy)
    render(<SystemHealth language="en" apiRequest={api} />)
    await waitFor(() => expect(screen.getByText('Everything reports normally.')).toBeTruthy())
    expect(screen.getByText('azure-prod')).toBeTruthy()
    expect(api).toHaveBeenCalledWith('/system/health')
  })

  it.each([
    ['en', 'No issues reported in the last snapshot. Measurement time unknown.'],
    ['tr', 'Son raporda sorun görünmüyor. Ölçüm zamanı bilinmiyor.'],
  ] as const)('does not claim current normal health without a measurement time in %s', async (language, expected) => {
    const { generated_at, ...undated } = healthy
    render(<SystemHealth language={language} apiRequest={vi.fn().mockResolvedValue(undated)} />)
    expect(await screen.findByText(expected)).toBeTruthy()
    expect(screen.queryByText(language==='tr'?'Her şey normal görünüyor.':'Everything reports normally.')).toBeNull()
  })

  it('counts a silent sensor, a failing connector and failed messages as problems', async () => {
    const api = vi.fn().mockResolvedValue({
      sensors: { online: 0, silent: [{ name: 'office-pc', last_heartbeat_at: '2026-11-14T10:00:00Z' }] },
      connectors: [{ ...healthy.connectors[0], healthy: false, status: 'error', last_error: 'Authentication failed' }],
      notifications: { enabled_channels: 1, pending: 0, failed_24h: 3 },
    })
    render(<SystemHealth language="en" apiRequest={api} />)
    await waitFor(() => expect(screen.getByText('3 problems need attention')).toBeTruthy())
    expect(screen.getByText(/office-pc: no heartbeat/)).toBeTruthy()
    expect(screen.getByText(/Authentication failed/)).toBeTruthy()
  })

  it.each([
    ['tr', 'Sistem sağlığı yükleniyor…', 'Sistem sağlığına ulaşılamıyor.', 'Her şey normal görünüyor.'],
    ['en', 'Loading system health…', 'System health is unavailable.', 'Everything reports normally.'],
  ] as const)('recovers after an initial failure in %s', async (language, loading, error, normal) => {
    vi.useFakeTimers()
    const api = vi.fn().mockRejectedValueOnce(new Error('private')).mockResolvedValue(healthy)
    render(<SystemHealth language={language} apiRequest={api} />)
    const status = screen.getByRole('status')
    expect(status.textContent).toBe(loading)
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(status.textContent).toContain(error)
    expect(status.textContent).not.toContain('private')
    await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
    expect(status.textContent).toBe(normal)
  })

  it('marks retained results as stale and clears the warning on recovery', async () => {
    vi.useFakeTimers()
    const api = vi.fn().mockResolvedValueOnce(healthy).mockRejectedValueOnce(new Error()).mockResolvedValue(healthy)
    render(<SystemHealth language="tr" apiRequest={api} />)
    await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
    expect(screen.getByRole('status').textContent).toContain('Bilinen son durum')
    expect(screen.getByText('azure-prod')).toBeTruthy()
    await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
    expect(screen.getByRole('status').textContent).toBe('Her şey normal görünüyor.')
  })

  it('does not count paused connectors as failures', async () => {
    const api = vi.fn().mockResolvedValue({
      ...healthy, connectors: [{ ...healthy.connectors[0], enabled: false, healthy: false }],
    })
    render(<SystemHealth language="en" apiRequest={api} />)
    expect(await screen.findByText('Paused')).toBeTruthy()
    expect(screen.getByText('Everything reports normally.')).toBeTruthy()
  })
})
