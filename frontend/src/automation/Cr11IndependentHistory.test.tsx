import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import AutomationCenter from './AutomationCenter'

// Independent read-only synthetic history. No backend, dispatch, or network.
const products = {
  simulate_host_isolation:'Fixture EDR', simulate_account_disable:'Fixture IAM',
  simulate_source_ip_block:'Fixture firewall', local_case:'Fixture case',
  notification_draft:'Fixture draft', simulate_failure:'Fixture fault',
}
const samples = {'demo-1':['alert','lab-a',90], 'demo-2':['case','lab-b',60], 'demo-3':['alert','lab-a',30]}
const author = 'synthetic-author'
const step = {action:'local_case',seconds:7,unavailable:false}
const track = {...step,offset_seconds:0,product:products.local_case,status:'simulated',effect:'open',compensation:'void'}
const simulated = (id:string) => ({
  status:'simulated',duration_seconds:7,reasons:[],timeline:[track],
  artifacts:[{id,kind:'case',sample:'demo-1',state:'open'}],
})
const rolled = {...simulated('fixture-old-case'),status:'rolled_back',undo:['local_case'],
  artifacts:[{id:'fixture-old-case',kind:'case',sample:'demo-1',state:'void'}]}
const skipped = {status:'skipped',duration_seconds:0,reasons:['trigger','scope'],timeline:[]}
const fault = (status:'timeout'|'failed') => ({
  status,duration_seconds:0,reasons:[],timeline:[],undo:[],
  failure:{product:products.local_case,action:'local_case',status},
})
const at = '2026-12-28T12:00:00Z'
const audit = (action:string, sample?:string, attempts:unknown[] = []) =>
  sample ? {actor:author,at,action,sample,attempts} : {actor:author,at,action}
const attempt = (action:string,status:string) => ({product:products.local_case,action,status})
const row = (book:string,version:number,overrides:Record<string,unknown>={}) => ({
  book,version,base:version-1,author,approved_by:null,cancelled_by:null,revoked_by:null,
  source:'manual',requires_approval:false,expires:'2099-01-01T00:00:00Z',
  trigger:'alert',scope:'lab-a',minimum:0,ttl_minutes:15,steps:[step],
  audit:[audit('proposed')],runs:{},...overrides,
})
// Audit entries are interleaved across samples; a later cancellation is not a run receipt.
const oldRuns = {'demo-1':rolled,'demo-2':skipped,'demo-3':fault('timeout')}
const oldAudit = [
  audit('proposed'),audit('simulated','demo-1',[attempt('local_case','simulated')]),
  audit('skipped','demo-2'),audit('rolled_back','demo-1',[attempt('void','rolled_back')]),
  audit('timeout','demo-3',[attempt('local_case','timeout')]),audit('cancelled'),
]
const old = row('triage',1,{cancelled_by:author,runs:oldRuns,audit:oldAudit})
const latest = row('triage',2,{
  runs:{'demo-1':simulated('fixture-current-case'),'demo-2':skipped},
  audit:[audit('proposed'),audit('simulated','demo-1',[attempt('local_case','simulated')]),audit('skipped','demo-2')],
})
const failedVersion = row('containment',1,{
  steps:[{...step,unavailable:true}],runs:{'demo-3':fault('failed')},
  audit:[audit('proposed'),audit('failed','demo-3',[attempt('local_case','failed')])],
})
const available = row('containment',2)
const center = (versions:unknown[]) => ({simulation_only:true,products,samples,actor:author,write:true,approve:true,versions})
const valid = center([old,latest,failedVersion,available])
const recovered = center([old,latest,failedVersion,available,row('containment',3)])
const cases: [string,unknown][] = [
  ['obsolete rollback contradicted by stored simulated status',center([
    {...old,runs:{...oldRuns,'demo-1':simulated('fixture-untrusted-case')}},latest,failedVersion,available,row('containment',3),
  ])],
  ['obsolete timeout receipt refers to missing sample run',center([
    {...old,runs:{'demo-1':rolled,'demo-2':skipped}},latest,failedVersion,available,row('containment',3),
  ])],
]
const words = {
  en:{refresh:'Refresh',current:'Up to date',stale:'Version history is out of date. Refresh the history before taking action.',
    invalid:'Invalid version history response.',empty:'No versions yet.',propose:'Propose version',preview:'Preview',
    cancel:'Cancel',simulate:'Simulate',rollback:'Roll back simulation',audit:'Audit',
    rolled:'Rolled back · 7 s',simulated:'Simulated · 7 s',skipped:'Skipped · 0 s',timeout:'Timeout · 0 s',failed:'Failed · 0 s',
    undo:'Undo order',local:'Local',cancelled:'Cancelled',lab:'History clears on server restart.'},
  tr:{refresh:'Yenile',current:'Güncel',stale:'Sürüm geçmişi güncel değil. İşlem yapmadan önce geçmişi yenileyin.',
    invalid:'Geçersiz sürüm geçmişi yanıtı.',empty:'Henüz sürüm yok.',propose:'Sürüm öner',preview:'Önizle',
    cancel:'İptal et',simulate:'Simüle et',rollback:'Simülasyonu geri al',audit:'Denetim',
    rolled:'Geri alındı · 7 sn',simulated:'Simüle edildi · 7 sn',skipped:'Atlandı · 0 sn',timeout:'Zaman aşımı · 0 sn',failed:'Hata · 0 sn',
    undo:'Geri alma sırası',local:'Yerel',cancelled:'İptal edildi',lab:'Geçmiş sunucu yeniden başladığında silinir.'},
} as const
type Lang = keyof typeof words
afterEach(()=>{cleanup();vi.unstubAllGlobals();vi.restoreAllMocks()})
const show = async(language:Lang,responses:unknown[]) => {
  const queue = [...responses]
  const network = vi.fn(()=>{throw new Error('Network forbidden in CR11 fixture')})
  vi.stubGlobal('fetch',network)
  const reads = vi.fn(async(path:string,init?:RequestInit)=>{
    expect(path).toBe('/automation')
    expect(init).toBeUndefined()
    expect(queue.length).toBeGreaterThan(0)
    return structuredClone(queue.shift())
  })
  await act(async()=>{render(<AutomationCenter language={language} apiRequest={reads}/>)})
  return {reads,network}
}
const refresh = async(language:Lang) => {
  await act(async()=>{fireEvent.click(screen.getByRole('button',{name:words[language].refresh}))})
}
const article = (name:RegExp) => within(screen.getByRole('heading',{name}).closest('article')!)
const button = (name:string) => screen.getByRole('button',{name})
const buttons = (name:string) => screen.getAllByRole('button',{name})
const assertTerminalHistory = (language:Lang) => {
  const t = words[language]
  const previous = article(/triage v1/)
  const current = article(/triage v2/)
  expect(previous.getByRole('heading').textContent).toContain(t.cancelled)
  expect(current.getByRole('heading').textContent).toContain(t.local)
  expect(previous.getByText(t.rolled)).toBeTruthy()
  expect(previous.getByText(t.timeout)).toBeTruthy()
  expect(previous.getByText(t.skipped)).toBeTruthy()
  expect(previous.getByText(/fixture-old-case · void/)).toBeTruthy()
  expect(previous.getByText(new RegExp(t.undo+' · local_case'))).toBeTruthy()
  expect(previous.getByText(t.audit)).toBeTruthy()
  expect(previous.getByText(/rolled_back demo-1/)).toBeTruthy()
  expect(previous.queryByRole('button',{name:t.rollback})).toBeNull()
  expect(current.getByText(t.simulated)).toBeTruthy()
  expect(article(/containment v1/).getByText(t.failed)).toBeTruthy()
  expect(current.getByText(t.skipped)).toBeTruthy()
  expect(current.getByText(/fixture-current-case · open/)).toBeTruthy()
  expect(current.getAllByRole('button',{name:t.rollback})).toHaveLength(1)
  expect(current.getAllByRole('button',{name:t.simulate})).toHaveLength(1)
}

for(const language of ['en','tr'] as const){
  const t=words[language]
  it.each(cases)(language+' retains last known multi-version evidence and locks writes: %s',async(_label,bad)=>{
    const {reads,network}=await show(language,[valid,bad,recovered])
    expect(screen.getByRole('status').textContent).toBe(t.current)
    assertTerminalHistory(language)
    expect(button(t.propose).matches(':disabled')).toBe(false)
    await refresh(language)
    expect(screen.getByRole('status').textContent).toBe(t.stale)
    expect(screen.getByRole('status').getAttribute('aria-live')).toBe('polite')
    expect(screen.getByRole('alert').textContent).toBe(t.invalid)
    expect(screen.queryByRole('heading',{name:/containment v3/})).toBeNull()
    expect(screen.queryByText(t.empty)).toBeNull()
    assertTerminalHistory(language)
    for(const name of [t.propose,t.preview,t.cancel,t.simulate,t.rollback]){
      for(const control of buttons(name)){
        expect(control.matches(':disabled')).toBe(true)
        fireEvent.click(control)
      }
    }
    expect(button(t.refresh).matches(':disabled')).toBe(false)
    expect(reads.mock.calls).toEqual([['/automation'],['/automation']])
    await refresh(language)
    expect(screen.getByRole('status').textContent).toBe(t.current)
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.getByRole('heading',{name:/containment v3/})).toBeTruthy()
    assertTerminalHistory(language)
    expect(button(t.propose).matches(':disabled')).toBe(false)
    expect(button(t.rollback).matches(':disabled')).toBe(false)
    expect(reads.mock.calls).toEqual([['/automation'],['/automation'],['/automation']])
    expect(network).not.toHaveBeenCalled()
  })
  it(language+' distinguishes valid terminal history, read-only permissions and legitimate empty reset',async()=>{
    const {reads,network}=await show(language,[valid,{...valid,write:false,approve:false},center([])])
    assertTerminalHistory(language)
    expect(screen.getByText(new RegExp(t.lab.replace('.','\\.')))).toBeTruthy()
    await refresh(language)
    expect(screen.getByRole('status').textContent).toBe(t.current)
    expect(screen.getByText(t.rolled)).toBeTruthy()
    expect(screen.getByText(t.failed)).toBeTruthy()
    for(const name of [t.propose,t.preview,t.cancel,t.simulate,t.rollback]){
      expect(screen.queryByRole('button',{name})).toBeNull()
    }
    await refresh(language)
    expect(screen.getByRole('status').textContent).toBe(t.current)
    expect(screen.getByText(t.empty)).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.queryByRole('heading',{name:/triage v/})).toBeNull()
    expect(button(t.propose).matches(':disabled')).toBe(false)
    expect(reads.mock.calls).toEqual([['/automation'],['/automation'],['/automation']])
    expect(network).not.toHaveBeenCalled()
  })
}
