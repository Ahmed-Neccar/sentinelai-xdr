import {afterEach, expect, it, vi} from 'vitest'
import {act, cleanup, fireEvent, render, screen, within} from '@testing-library/react'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'

// Fictional records only. The #405-like row uses that revision's event shape;
// the V3-like row uses today's equivalent shape. Neither is historical user data.
const user = {id:'00000000-0000-4000-8000-000000000081', organization_id:'00000000-0000-4000-8000-000000000082', email:'fixture@example.invalid', full_name:'Fixture', roles:['analyst'], is_active:true}
const common = {event_type:'process.start', severity:'informational', host_id:'fixture-device'}
const old = {...common, id:'00000000-0000-4000-8000-000000000083', event_time:'2026-12-28T10:00:00Z', source_name:'Synthetic #405-like', attributes:{process_name:'C:/fixture/old-marker.exe', parent_process_name:'fixture-parent-old.exe'}}
const recent = {...common, id:'00000000-0000-4000-8000-000000000084', event_time:'2027-01-01T11:30:00Z', source_name:'Synthetic V3-like', attributes:{process_name:'C:/fixture/new-marker.exe', parent_process_name:'fixture-parent-new.exe'}}
const fixtureTime = new Date('2027-01-01T12:00:00Z')
const page = (items: (typeof old)[]) => Response.json({items,total:items.length,page:1,page_size:100})
const tick = async () => act(async () => {await vi.advanceTimersByTimeAsync(0)})
const read = (blob: Blob) => new Promise<string>((resolve,reject) => {
  const reader = new FileReader()
  reader.onload = () => resolve(String(reader.result))
  reader.onerror = () => reject(reader.error)
  reader.readAsText(blob)
})

afterEach(() => {
  cleanup(); vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks()
  localStorage.clear(); history.replaceState(null, '', '#/'); setAccessToken(''); setHttpLanguage('en')
})

it.each(['tr','en'])('keeps explicitly synthetic #405-like and V3-like records distinct through detail, time filtering and CSV (%s)', async language => {
  const tr = language === 'tr'
  const files: Blob[] = []
  const ranges: number[] = []
  vi.useFakeTimers()
  vi.setSystemTime(fixtureTime)
  localStorage.setItem('sentinel-language', language)
  history.replaceState(null, '', '#/events')
  vi.stubGlobal('URL', class extends URL {
    static createObjectURL(blob:Blob) {files.push(blob); return 'blob:fixture'}
    static revokeObjectURL() {}
  })
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  vi.stubGlobal('fetch', vi.fn(async (url:string) => {
    if (url === '/api/v1/auth/refresh') return Response.json({access_token:'fixture',user})
    if (url.startsWith('/api/v1/events?')) {
      const p = new URLSearchParams(url.split('?')[1])
      if (!p.has('from')) return page([recent,old])
      const hours = (Date.parse(p.get('to')!) - Date.parse(p.get('from')!)) / 3600000
      ranges.push(hours)
      if (hours === 1) return page([recent])
      return Response.json({}, {status:503})
    }
    if (url === '/api/v1/detections?page_size=30') return Response.json({items:[],total:0})
    if (url === '/api/v1/cases/pending-approvals') return Response.json({items:[],waiting_for_me:0})
    return Response.json({}, {status:503})
  }))
  const view = render(<App/>)
  await tick()
  const rows = () => Array.from(view.container.querySelectorAll<HTMLElement>('.table-wrap tbody tr'))
  const chart = screen.getByRole('region',{name:tr?'Olay analizi':'Event analysis'})
  expect(chart.textContent).toContain('2 / 2')
  expect(rows()).toHaveLength(2)
  for (const [marker,source,file,other] of [
    ['old-marker.exe','Synthetic #405-like',old.attributes.process_name,'new-marker.exe'],
    ['new-marker.exe','Synthetic V3-like',recent.attributes.process_name,'old-marker.exe']
  ]) {
    const row = rows().find(r => r.textContent?.includes(marker))!
    expect(row).toBeTruthy()
    expect(row.textContent).toContain(source)
    expect(row.textContent).not.toContain(other)
    fireEvent.click(row)
    const detail = screen.getByRole('dialog')
    expect(within(detail).getByText(marker,{exact:true})).toBeTruthy()
    expect(detail.querySelector('pre')?.textContent).toContain(file)
    expect(detail.textContent).not.toContain(other)
    fireEvent.keyDown(document.activeElement!,{key:'Escape'})
    expect(screen.queryByRole('dialog')).toBeNull()
  }
  const csv = screen.getByRole('button',{name:tr?'CSV olarak d\u0131\u015fa aktar':'Export CSV'}) as HTMLButtonElement
  expect(csv.disabled).toBe(false)
  fireEvent.click(csv)
  expect(files).toHaveLength(1)
  fireEvent.change(screen.getByLabelText(tr?'Zaman aral\u0131\u011f\u0131':'Time range'),{target:{value:'1h'}})
  await tick()
  expect(ranges).toEqual([1])
  expect(chart.textContent).toContain('1 / 1')
  expect(rows()).toHaveLength(1)
  expect(rows()[0].textContent).toContain('new-marker.exe')
  expect(rows()[0].textContent).not.toContain('old-marker.exe')
  expect(csv.disabled).toBe(false)
  fireEvent.click(csv)
  expect(files).toHaveLength(2)
  vi.useRealTimers()
  const [both,current] = await Promise.all(files.map(read))
  expect(both).toContain(old.attributes.process_name)
  expect(both).toContain(recent.attributes.process_name)
  expect(current).toContain(recent.attributes.process_name)
  expect(current).not.toContain(old.attributes.process_name)
})
