import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import CloudConnectors from '../../CloudConnectors'
import { recentJobs } from './Flow'

afterEach(cleanup)
function mount(apiRequest=vi.fn().mockResolvedValue([]),language:'en'|'tr'='en',role='administrator') {
  return render(<CloudConnectors user={{roles:[role]}} language={language} setError={vi.fn()} apiRequest={apiRequest}/>)
}
const click=(name:string)=>fireEvent.click(screen.getByRole('button',{name}))
const fill=(input:HTMLElement,value:string)=>fireEvent.change(input,{target:{value}})

it.each(['tr','en'] as const)('completes a local rehearsal without writes in %s',async lang=>{
  const api=vi.fn().mockResolvedValue([])
  mount(api,lang)
  const next=lang==='tr'?'Devam':'Continue'
  fill(screen.getByRole('textbox'),'Demo')
  fireEvent.click(screen.getByRole('checkbox'))
  click(next)
  click(lang==='tr'?'Tekrarı simüle et':'Simulate replay')
  expect(screen.getByText(lang==='tr'?'Yinelenen':'Duplicates').textContent).toContain('1')
  click(next)
  click(lang==='tr'?'Örneği bitir':'Finish sample')
  expect(await screen.findByText(/No connector was created|Bağlantı oluşturulmadı/)).toBeTruthy()
  expect(api.mock.calls).toEqual([['/cloud-connectors']])
})

it('sends only the final confirmed configuration and hides secrets during review',async()=>{
  const api=vi.fn().mockResolvedValue([])
  const {container}=mount(api)
  fill(screen.getByRole('textbox'),'Demo')
  click('Continue')
  container.querySelectorAll('input[type=password][required]').forEach(input=>fill(input as HTMLElement,'synthetic-only'))
  click('Continue')
  expect(container.innerHTML).not.toContain('synthetic-only')
  expect(api).toHaveBeenCalledTimes(1)
  click('Save connector')
  await screen.findByText('Source saved.')
  expect(api.mock.calls[1][1].method).toBe('POST')
  expect(JSON.parse(api.mock.calls[1][1].body).name).toBe('Demo')
})

it('matches only managed cloud imports for the same source and provider',()=>{
  const sources=[{id:'a',name:'Cloud: A',source_type:'entra_signin',config:{connector_managed:true}}]
  const job={data_source_id:'a',adapter:'entra_signin',original_filename:'cloud-connector-entra_signin.json',created_at:'2026-01-01',stats:{duplicates:2}}
  const result=recentJobs(sources,[{...job,data_source_id:'b'},{...job,adapter:'other'},job])
  expect(result.get('a')).toBe(job)
})

it('keeps the read-only list visible when job counts are unavailable',async()=>{
  const api=vi.fn().mockResolvedValueOnce([{name:'Demo',id:'a',provider:'azure_activity',status:'healthy'}]).mockRejectedValue(new Error())
  mount(api,'en','analyst')
  await screen.findByText('Counts unavailable')
  expect(screen.queryByRole('textbox')).toBeNull()
  expect(screen.getByText('Demo')).toBeTruthy()
})

it('shows a failure instead of an empty registry and recovers on refresh',async()=>{
  const api=vi.fn().mockRejectedValueOnce(new Error()).mockResolvedValue([])
  mount(api)
  await screen.findByRole('alert')
  click('Refresh')
  await waitFor(()=>expect(screen.queryByRole('alert')).toBeNull())
})

// A list entry reports its provider and last poll, not live-support acceptance.
it.each(['en','tr'] as const)('labels the actual provider and historical poll honestly in %s', async lang => {
  const providers = [
    ['aws_cloudtrail', 'AWS CloudTrail'],
    ['azure_activity', 'Azure Activity Log'],
    ['gcp_audit', 'Google Cloud Audit Logs'],
    ['entra_signin', 'Microsoft Entra sign-ins'],
    ['unknown', lang === 'tr' ? 'Bilinmeyen sağlayıcı' : 'Unknown provider'],
  ]
  const api = vi.fn(async (path: string) => {
    if (path === '/cloud-connectors') return providers.map(([provider], index) => ({
      id: 'fixture-' + index, name: 'Fixture ' + index, provider, enabled: false,
      status: 'healthy', last_success_at: '2026-01-01T00:00:00Z',
    }))
    return {items: []}
  })
  mount(api, lang, 'analyst')
  for (const [index, [, label]] of providers.entries()) {
    const row = (await screen.findByText('Fixture ' + index)).closest('tr')!
    expect(within(row).getByText(label)).toBeTruthy()
    expect(within(row).getByText(lang === 'tr' ? 'Son başarılı sorgu kaydedildi.' : 'Last successful poll recorded.')).toBeTruthy()
    expect(within(row).queryByText(lang === 'tr' ? 'Bu kaynaktan olaylar alınıyor.' : 'Events are being collected from this source.')).toBeNull()
  }
  expect(api.mock.calls.every(call => call.length === 1)).toBe(true)
})
