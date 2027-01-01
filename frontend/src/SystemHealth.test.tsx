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

it.each([
  ['en', 'An older health snapshot was received. Current status could not be verified.', 'Everything reports normally.'],
  ['tr', 'Daha eski bir sağlık raporu alındı. Güncel durum doğrulanamadı.', 'Her şey normal görünüyor.'],
] as const)('retains newer health evidence instead of displaying an older healthy result in %s', async (language, oldWarning, normal) => {
  vi.useFakeTimers()
  const newer = {...healthy, generated_at:'2026-11-14T10:05:00Z', sensors:{online:0,silent:[{name:'synthetic-sensor',last_heartbeat_at:'2026-11-14T10:00:00Z'}]}}
  const api = vi.fn().mockResolvedValueOnce(newer).mockResolvedValueOnce(healthy).mockResolvedValueOnce({...healthy,generated_at:'2026-11-14T10:10:00Z'})
  render(<SystemHealth language={language} apiRequest={api}/>)
  await act(async()=>{await vi.advanceTimersByTimeAsync(0)})
  expect(screen.getByText(/synthetic-sensor/)).toBeTruthy()
  await act(async()=>{await vi.advanceTimersByTimeAsync(30000)})
  expect(screen.getByRole('status').textContent).toBe(oldWarning)
  expect(screen.getByText(/synthetic-sensor/)).toBeTruthy()
  expect(screen.queryByText(normal)).toBeNull()
  await act(async()=>{await vi.advanceTimersByTimeAsync(30000)})
  expect(screen.getByRole('status').textContent).toBe(normal)
  expect(screen.queryByText(/synthetic-sensor/)).toBeNull()
})

it.each([
  ['en','Polling normally','Last known status was normal. Current status unverified.'],
  ['tr','Normal sorgulanıyor','Son bilinen durum normaldi. Güncellik doğrulanamadı.'],
] as const)('qualifies retained healthy connector rows after refresh failure in %s', async (language, normal, stale) => {
  vi.useFakeTimers()
  const api = vi.fn().mockResolvedValueOnce(healthy).mockRejectedValueOnce(new Error('synthetic')).mockResolvedValue(healthy)
  render(<SystemHealth language={language} apiRequest={api}/>)
  await act(async()=>{await vi.advanceTimersByTimeAsync(0)})
  expect(screen.getByText(new RegExp(normal))).toBeTruthy()
  await act(async()=>{await vi.advanceTimersByTimeAsync(30000)})
  expect(screen.getByText(new RegExp(stale))).toBeTruthy()
  expect(screen.queryByText(new RegExp(normal))).toBeNull()
  await act(async()=>{await vi.advanceTimersByTimeAsync(30000)})
  expect(screen.getByText(new RegExp(normal))).toBeTruthy()
})

it.each([
  ['en','Health snapshot time missing. Showing the last verified snapshot.','An older health snapshot was received. Current status could not be verified.','Everything reports normally.'],
  ['tr','Sağlık raporu zamanı eksik. Son doğrulanmış rapor gösteriliyor.','Daha eski bir sağlık raporu alındı. Güncel durum doğrulanamadı.','Her şey normal görünüyor.'],
] as const)('does not let an undated healthy snapshot overwrite a dated problem in %s',async(language,undatedWarning,oldWarning,normal)=>{
  vi.useFakeTimers()
  const newer={...healthy,generated_at:'2026-11-14T10:05:00Z',sensors:{online:0,silent:[{name:'synthetic-sensor',last_heartbeat_at:'2026-11-14T10:00:00Z'}]}}
  const {generated_at,...undated}=healthy
  const api=vi.fn().mockResolvedValueOnce(newer).mockResolvedValueOnce(undated).mockResolvedValueOnce(healthy).mockResolvedValueOnce({...healthy,generated_at:'2026-11-14T10:10:00Z'})
  render(<SystemHealth language={language} apiRequest={api}/>)
  await act(async()=>{await vi.advanceTimersByTimeAsync(0)})
  expect(screen.getByText(/synthetic-sensor/)).toBeTruthy()
  await act(async()=>{await vi.advanceTimersByTimeAsync(30000)})
  expect(screen.getByRole('status').textContent).toBe(undatedWarning)
  expect(screen.getByText(/synthetic-sensor/)).toBeTruthy()
  await act(async()=>{await vi.advanceTimersByTimeAsync(30000)})
  expect(screen.getByRole('status').textContent).toBe(oldWarning)
  expect(screen.getByText(/synthetic-sensor/)).toBeTruthy()
  await act(async()=>{await vi.advanceTimersByTimeAsync(30000)})
  expect(screen.getByRole('status').textContent).toBe(normal)
  expect(screen.queryByText(/synthetic-sensor/)).toBeNull()
})

it.each([
 ['en','Notification channel enabled. No active reporting source verified.','Everything reports normally.'],
 ['tr','Bildirim kanalı etkin. Aktif raporlama kaynağı doğrulanmadı.','Her şey normal görünüyor.']
] as const)('does not claim general normal health from an enabled channel alone in %s',async(language,message,normal)=>{
 const api=vi.fn().mockResolvedValue({...healthy,sensors:{online:0,silent:[]},connectors:[]})
 render(<SystemHealth language={language} apiRequest={api}/>)
 expect(await screen.findByText(message)).toBeTruthy()
 expect(screen.queryByText(normal)).toBeNull()
})
