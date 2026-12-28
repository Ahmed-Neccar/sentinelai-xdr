import {afterEach, expect, it, vi} from 'vitest'
import {act, cleanup, fireEvent, render, screen, within, waitFor} from '@testing-library/react'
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
function mount(language: string, feed: (url: string) => Response | Promise<Response>) {
  localStorage.setItem('sentinel-language', language)
  history.replaceState(null, '', '#/events')
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url === '/api/v1/auth/refresh') return Response.json({access_token: 'test', user})
    if (url.startsWith('/api/v1/events?')) return feed(url)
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

it.each(['tr','en'])('binds chart, rows and CSV to the latest requested time range (%s)', async language => {
  const tr = language === 'tr'
  const l = labels(tr)
  const day = deferred()
  const hour = deferred()
  const files: Blob[] = []
  vi.stubGlobal('URL', class extends URL {
    static createObjectURL(blob: Blob) { files.push(blob); return 'blob:fixture' }
    static revokeObjectURL() {}
  })
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  function page(host: string, ageHours: number, total: number) {
    return response([{...event, host_id: host,
      event_time: new Date(Date.now() - ageHours * 3600000).toISOString()}], total)
  }
  const windows: number[] = []
  mount(language, url => {
    const p = new URLSearchParams(url.split('?')[1])
    if (!p.has('from')) return page('old-window', 240, 9)
    const hours = (Date.parse(p.get('to')!) - Date.parse(p.get('from')!)) / 3600000
    windows.push(hours)
    if (hours === 24) return day.promise
    if (hours === 1) return hour.promise
    return Response.json({}, {status: 503})
  })
  const chart = await screen.findByRole('region', {name: l.region})
  await waitFor(() => expect(chart.textContent).toContain('1 / 9'))
  const range = screen.getByLabelText(tr ? 'Zaman aralığı' : 'Time range')
  const csv = screen.getByRole('button', {name: tr ? 'CSV olarak dışa aktar' : 'Export CSV'}) as HTMLButtonElement
  const choose = (value: string) => fireEvent.change(range, {target: {value}})
  choose('24h')
  choose('1h')
  expect(windows).toEqual([24, 1])
  expect(chart.textContent).toContain(l.loading)
  expect(chart.textContent).not.toContain('1 / 9')
  fireEvent.click(csv)
  const pendingExports = files.splice(0)
  await act(async () => hour.deliver(page('current-window', 0.5, 2)))
  await waitFor(() => expect(chart.textContent).toContain('1 / 2'))
  await act(async () => day.deliver(page('late-window', 12, 7)))
  expect(chart.textContent).toContain('1 / 2')
  expect(chart.textContent).not.toContain(l.stale)
  expect(document.body.textContent).toContain('current-window')
  expect(document.body.textContent).not.toContain('late-window')
  fireEvent.click(csv)
  expect(files).toHaveLength(1)
  function read(blob: Blob) {
    return new Promise<string>((resolve, reject) => {
      const reader = new FileReader()
      reader.onload = () => resolve(String(reader.result))
      reader.onerror = () => reject(reader.error)
      reader.readAsText(blob)
    })
  }
  const exported = await read(files[0])
  expect(exported).toContain('current-window')
  expect(exported).not.toMatch(/late-window|old-window/)
  choose('7d')
  await waitFor(() => expect(chart.textContent).toContain(l.error))
  expect(chart.textContent).not.toContain(l.stale)
  expect(csv.disabled).toBe(true)
  expect(await Promise.all(pendingExports.map(read))).toEqual([])
})

for (const paused of [false, true]) {
  it.each(['tr','en'])('keeps event text search and CSV aligned (paused=' + paused + ', %s)', async language => {
    const tr = language === 'tr'
    const l = labels(tr)
    const queries: (string|null)[] = []
    const next = deferred()
    const files: Blob[] = []
    vi.stubGlobal('URL', class extends URL {
      static createObjectURL(blob: Blob) { files.push(blob); return 'blob:fixture' }
      static revokeObjectURL() {}
    })
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    mount(language, url => {
      const q = new URLSearchParams(url.split('?')[1]).get('q')
      queries.push(q)
      return q ? next.promise : response([{...event, host_id:'before-search'}], 8)
    })
    const chart = await screen.findByRole('region', {name:l.region})
    await waitFor(() => expect(chart.textContent).toContain('1 / 8'))
    const input = screen.getByLabelText(tr ? 'Olaylarda ara…' : 'Search events…')
    const csv = screen.getByRole('button', {name:tr ? 'CSV olarak dışa aktar' : 'Export CSV'}) as HTMLButtonElement
    const rows = () => document.querySelector('.data-panel tbody')?.textContent ?? ''
    expect(rows()).toContain('before-search')
    if (paused) {
      fireEvent.click(screen.getByText(tr ? 'Duraklat' : 'Pause'))
      expect(csv.disabled).toBe(false)
      expect(chart.textContent).toContain('1 / 8')
    }
    vi.useFakeTimers()
    try {
      fireEvent.change(input, {target:{value:'needle'}})
      await act(async () => {await vi.advanceTimersByTimeAsync(paused ? 5500 : 299)})
      expect(queries).toEqual([null])
      fireEvent.click(csv)
      const observed = {disabled:csv.disabled, oldRow:rows().includes('before-search'),
        oldChart:chart.textContent?.includes('1 / 8'), files:files.length}
      expect.soft(observed).toEqual({disabled:true, oldRow:false, oldChart:false, files:0})
      if (paused) {
        expect.soft(chart.textContent).toContain(tr ? 'Filtre değişti' : 'Filter changed')
        expect(screen.getByText(tr ? 'Duraklatıldı' : 'Paused')).toBeTruthy()
        fireEvent.click(screen.getByText(tr ? 'Sürdür' : 'Resume'))
      } else {
        expect(chart.textContent).toContain(l.loading)
        await act(async () => {await vi.advanceTimersByTimeAsync(1)})
      }
      expect(queries).toEqual([null,'needle'])
      expect(csv.disabled).toBe(true)
      await act(async () => next.deliver(response([{...event,host_id:'needle'}],1)))
    } finally {
      vi.useRealTimers()
    }
    await waitFor(() => expect(chart.textContent).toContain('1 / 1'))
    expect(rows()).toContain('needle')
    expect(csv.disabled).toBe(false)
    fireEvent.click(csv)
    const exported = await new Promise<string>((resolve,reject) => {
      const reader = new FileReader()
      reader.onload = () => resolve(String(reader.result))
      reader.onerror = () => reject(reader.error)
      reader.readAsText(files[files.length-1])
    })
    expect(exported).toContain('needle')
    expect(exported).not.toContain('before-search')
  })
}
