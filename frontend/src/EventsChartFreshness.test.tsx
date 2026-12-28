import {afterEach, expect, it, vi} from 'vitest'
import {act, cleanup, render, screen, within, waitFor} from '@testing-library/react'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  localStorage.clear()
  history.replaceState(null, '', '#/')
  setAccessToken('')
  setHttpLanguage('en')
})

const user = {
  id: '00000000-0000-4000-8000-000000000001',
  organization_id: '00000000-0000-4000-8000-000000000002',
  email: 'fixture@example.invalid', full_name: 'Fixture', roles: ['administrator'], is_active: true,
}
const event = {
  id: '00000000-0000-4000-8000-000000000003',
  event_time: '2026-12-28T09:00:00Z', event_type: 'net.conn',
  severity: 'informational', host_id: 'fixture-device', attributes: {},
}
const response = (items: typeof event[], total: number) =>
  Response.json({items, total, page: 1, page_size: 100})
function deferred() {
  let deliver!: (value: Response) => void
  const promise = new Promise<Response>(resolve => { deliver = resolve })
  return {promise, deliver}
}
function mount(language: string, feed: () => Response | Promise<Response>) {
  localStorage.setItem('sentinel-language', language)
  history.replaceState(null, '', '#/events')
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url === '/api/v1/auth/refresh') return Response.json({access_token: 'test', user})
    if (url.startsWith('/api/v1/events?')) return feed()
    if (url === '/api/v1/detections?page_size=30') return Response.json({items: [], total: 0})
    if (url === '/api/v1/cases/pending-approvals') return Response.json({items: [], waiting_for_me: 0})
    return Response.json({}, {status: 503})
  }))
  render(<App/>)
}
const labels = (tr: boolean) => ({
  region: tr ? 'Olay analizi' : 'Event analysis',
  title: tr ? 'Zamana göre olaylar' : 'Events over time',
  loading: tr ? 'Grafik yükleniyor' : 'Loading chart',
  error: tr ? 'Grafik verisi alınamadı' : 'Chart data unavailable',
  stale: tr ? 'Son doğrulanan grafik' : 'Last confirmed chart',
})
it.each(['tr','en'])('does not show a fabricated zero before the first result or on failure (%s)', async language => {
  const first = deferred()
  mount(language, () => first.promise)
  const l = labels(language === 'tr')
  const chart = await screen.findByRole('region', {name: l.region})
  expect(chart.textContent).not.toContain('0 / 0')
  expect(chart.textContent).toContain(l.loading)
  expect(chart.querySelector('figure')).toBeNull()
  await act(async () => first.deliver(Response.json({}, {status: 503})))
  await waitFor(() => expect(chart.textContent).toContain(l.error))
  expect(chart.textContent).not.toContain('0 / 0')
  expect(chart.querySelector('figure')).toBeNull()
})
it.each(['tr','en'])('labels retained chart after silent failure and recovers to a confirmed zero (%s)', async language => {
  let calls = 0
  mount(language, () => {
    calls++
    if (calls === 1) return response([event], 2)
    if (calls === 2) return Response.json({}, {status: 503})
    return response([], 0)
  })
  const l = labels(language === 'tr')
  const chart = await screen.findByRole('region', {name: l.region})
  await waitFor(() => expect(chart.textContent).toContain(l.title + ' · 1 / 2'))
  expect(chart.querySelector('figure')).not.toBeNull()
  await waitFor(() => expect(calls).toBeGreaterThanOrEqual(2), {timeout: 7000})
  await waitFor(() => expect(chart.textContent).toContain(l.stale))
  expect(chart.textContent).toContain('1 / 2')
  expect(chart.querySelector('figure')).not.toBeNull()
  await waitFor(() => expect(chart.textContent).toContain(l.title + ' · 0 / 0'), {timeout: 7000})
  expect(chart.textContent).not.toContain(l.stale)
  expect(within(chart).queryByRole('figure')).toBeNull()
}, 16000)
