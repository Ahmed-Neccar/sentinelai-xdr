import { act, cleanup, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import SystemHealth from './SystemHealth'

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

const healthy = {
  sensors: { online: 2, silent: [] },
  connectors: [
    { name: 'azure-prod', provider: 'azure_activity', status: 'idle', healthy: true, enabled: true, last_success_at: null, last_error: null },
  ],
  notifications: { enabled_channels: 1, pending: 0, failed_24h: 0 },
}

describe('SystemHealth', () => {
  it('separates pending deliveries from failures and clears the warning on recovery', async () => {
    vi.useFakeTimers()
    const snapshot = (failed_24h: number) => ({
      ...healthy, notifications: { enabled_channels: 1, pending: 7, failed_24h },
    })
    const api = vi.fn().mockResolvedValueOnce(snapshot(4)).mockResolvedValue(snapshot(0))
    render(<SystemHealth language="en" apiRequest={api} />)
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(screen.getByText(/7 waiting/).textContent).toContain('4 failed in 24 hours')
    expect(screen.getByRole('status').textContent).not.toContain('Everything reports normally')
    await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
    expect(screen.getByText(/7 waiting/).textContent).toContain('0 failed in 24 hours')
    expect(screen.getByRole('status').textContent).toBe('Everything reports normally.')
  })

  it('says everything is normal when nothing is wrong', async () => {
    const api = vi.fn().mockResolvedValue(healthy)
    render(<SystemHealth language="en" apiRequest={api} />)
    await waitFor(() => expect(screen.getByText('Everything reports normally.')).toBeTruthy())
    expect(screen.getByText('azure-prod')).toBeTruthy()
    expect(api).toHaveBeenCalledWith('/system/health')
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
