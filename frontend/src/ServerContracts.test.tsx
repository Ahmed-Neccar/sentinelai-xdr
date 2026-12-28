import {afterEach,expect,it,vi} from 'vitest'
import {cleanup,render,screen,fireEvent,waitFor} from '@testing-library/react'
import {ServerSearches} from './features/events/ServerSearches'
import {api} from './services/http'
import {report} from './AccountLab'
import SummaryReports from './SummaryReports'
import SystemHealth from './SystemHealth'

vi.mock('./services/http',()=>({api:vi.fn()}))
vi.mock('./AccountLab',()=>({report:vi.fn()}))
afterEach(()=>{cleanup();vi.restoreAllMocks();vi.resetAllMocks()})
const request=vi.mocked(api)
const view={host:'demo',range:'24h' as const,query:' auth ',severity:'high',type:'',source:'',hidden:['TIME']}
const click=(name:string)=>fireEvent.click(screen.getByText(name))

it('saves private server criteria, reruns them under current credentials and confirms deletion',async()=>{
 const item={owned:true,id:'one',name:'Demo',criteria:{range:'24h'}}
 const page={items:[item],page:1,size:10,total:1}
 request.mockResolvedValueOnce(item).mockResolvedValueOnce(page)
   .mockResolvedValueOnce({total:1,as_of:'2026-01-01T00:01Z',items:[{id:'sample',event_type:'login',event_time:'2026-01-01T00:00Z'}]})
   .mockResolvedValueOnce({deleted:true}).mockResolvedValueOnce({...page,total:0,items:[]})
 render(<ServerSearches tr={false} view={view}/>)
 click('My server searches')
 fireEvent.change(screen.getByLabelText('Search name'),{target:{value:'Demo'}})
 click('Save filters on server')
 await screen.findByText('Private search saved.')
 expect(request).toHaveBeenNthCalledWith(1,'/saved-searches',{method:'POST',body:JSON.stringify({name:'Demo',criteria:{range:'24h',host:'demo',type:null,severity:'high',query:'auth'}})})
 click('Run · Demo')
 await screen.findByText(/login.*sample/)
 expect(request).toHaveBeenLastCalledWith('/saved-searches/one/run',{method:'POST'})
 const confirm=vi.spyOn(window,'confirm').mockReturnValue(false)
 click('Delete · Demo')
 expect(request).toHaveBeenCalledTimes(3)
 confirm.mockReturnValue(true)
 click('Delete · Demo')
 await screen.findByText('No searches.')
 expect(request).toHaveBeenNthCalledWith(4,'/saved-searches/one',{method:'DELETE'})
})

it('does not silently drop an unsupported source filter or expose a failed request',async()=>{
 request.mockRejectedValue(Error('internal'))
 render(<ServerSearches tr view={{...view,source:'local label'}}/>)
 click('Sunucudaki aramalarım')
 fireEvent.change(screen.getByLabelText('Arama adı'),{target:{value:'test'}})
 click('Filtreleri sunucuya kaydet')
 expect(request).not.toHaveBeenCalled()
 click('Aramaları yenile')
 await screen.findByText(/İstek başarısız/)
 expect(document.body.textContent).not.toContain('internal')
})

it.each(['analyst','administrator','auditor'])('authorizes all report formats for %s only with a valid snapshot',async role=>{
 request.mockResolvedValue({event_count:10,detection_count:2,open_cases:1})
 const tr=role==='analyst'
 const {rerender}=render(<SummaryReports tr={tr} roles={['ingestion_service']}/>)
 expect(screen.queryByText('CSV')).toBeNull()
 rerender(<SummaryReports tr={tr} roles={[role]}/>)
 for(const format of ['CSV','Excel','PDF']){
  click(format==='PDF'?tr?'Yazdır / PDF kaydet':'Print / Save PDF':format)
  await waitFor(()=>expect(report).toHaveBeenLastCalledWith(expect.arrayContaining([[tr?'Olaylar':'Events','10']]),format))
 }
 request.mockResolvedValueOnce({event_count:'=1'})
 click('CSV')
 await screen.findByRole('alert')
 expect(report).toHaveBeenCalledTimes(3)
 expect(request).toHaveBeenCalledWith('/reports/summary')
})

it.each(['tr','en'] as const)('calculates heartbeat and connector delays against server time in %s',async language=>{
 const apiRequest=vi.fn().mockResolvedValue({generated_at:'2026-01-01T12:00Z',
  sensors:{online:0,silent:[{name:'lab',last_heartbeat_at:'2026-01-01T11:43Z'}]},
  connectors:[{name:'sample',provider:'azure_activity',status:'error',enabled:true,healthy:false,last_success_at:'2026-01-01T11:37Z',last_error:null}],
  notifications:{enabled_channels:1,pending:2,failed_24h:1}})
 render(<SystemHealth language={language} apiRequest={apiRequest}/>)
 await screen.findByText(/17 (min|dk)/)
 screen.getByText(/23 (min|dk)/)
 screen.getByText(/Son 24 saatte|Messages queued/)
})

import {RecoveryJobs} from './RecoveryJobs'
it.each([true,false])('separates request and approval tr=%s',async tr=>{
 vi.spyOn(window,'confirm').mockReturnValue(true)
 const id='00000000-1111-4222-8333-444444444444'
 const job={id,requester:'a',operation:'backup',status:'requested'}
 request.mockResolvedValueOnce(job).mockResolvedValueOnce({...job,approver:'b',status:'approved'})
 const {rerender}=render(<RecoveryJobs actor="a" tr={tr}/>)
 click(tr?'Kurtarma talepleri':'Recovery requests')
 click(tr?'Yedekleme talep et':'Request backup')
 await screen.findByText(/Requested|Talep edildi/)
 const approve=tr?'Talebi onayla':'Approve request'
 expect(screen.queryByText(approve)).toBeNull()
 rerender(<RecoveryJobs actor="b" tr={tr}/>)
 click(approve)
 await screen.findByText(/Approved|Onaylandı/)
 expect(request).toHaveBeenLastCalledWith('/recovery-jobs/'+id+'/approve',{method:'POST'})
})
it('shares only by consent and hides deletion for other owners',async()=>{
 vi.spyOn(window,'confirm').mockReturnValue(true)
 request.mockResolvedValueOnce({}).mockResolvedValueOnce({items:[{id:'x',name:'Shared item',shared:true,owned:false,criteria:{range:'24h'}}],total:1,page:1,size:10})
 render(<ServerSearches tr={false} view={view}/>)
 click('My server searches')
 fireEvent.change(screen.getByLabelText('Search name'),{target:{value:'Demo'}})
 click('Share with organization')
 fireEvent.submit(screen.getByLabelText('Search name').closest('form')!)
 await screen.findByText('Shared item')
 expect(screen.queryByText('Delete · Shared item')).toBeNull()
 expect(request).toHaveBeenCalledWith('/saved-searches',expect.objectContaining({body:expect.stringContaining('"shared":true')}))
})

it.each(['en','tr'] as const)('exports only counts consistent with the same severity snapshot (%s)',async language=>{
 const tr=language==='tr'
 const snapshot={generated_at:'2026-12-28T12:00:00Z',event_count:3,detection_count:0,open_cases:0}
 request.mockResolvedValueOnce({...snapshot,severity_distribution:{high:1}})
   .mockResolvedValueOnce({...snapshot,severity_distribution:{}})
   .mockResolvedValueOnce({...snapshot,detection_count:3,severity_distribution:{high:1,low:2}})
 render(<SummaryReports tr={tr} roles={['analyst']}/>)
 const csv=screen.getByRole('button',{name:'CSV'}) as HTMLButtonElement
 fireEvent.click(csv)
 await waitFor(()=>expect(csv.disabled).toBe(false))
 expect(report).not.toHaveBeenCalled()
 expect(screen.getByRole('alert').textContent).toBe(tr?'Özet alınamadı. Tekrar deneyin.':'Summary unavailable. Retry.')
 for(const count of ['0','3']){
  fireEvent.click(csv)
  await waitFor(()=>expect(report).toHaveBeenLastCalledWith(expect.arrayContaining([
   [tr?'Olaylar':'Events','3'],[tr?'Tespitler':'Detections',count],[tr?'Açık vakalar':'Open cases','0']
  ]),'CSV'))
  expect(screen.queryByRole('alert')).toBeNull()
 }
 expect(report).toHaveBeenCalledTimes(2)
 expect(request).toHaveBeenCalledTimes(3)
})
