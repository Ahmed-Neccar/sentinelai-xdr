import { Component, type ReactNode } from 'react'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { api } from '../services/http'
import AutomationCenter from './AutomationCenter'
import { isCenter } from './automationContract'
import { audit, center, failed, preview, simulated, skipped, step, timelineStep, version } from './automationTestFixtures'

afterEach(()=>{cleanup();vi.unstubAllGlobals();vi.restoreAllMocks()})
const known = center({versions:[version()]})
const run = simulated()
const badCenter = (row:unknown) => center({versions:[row]})
const badRun = (value:unknown) => badCenter(version({runs:{'demo-1':value}}))
const without = (value:Record<string,unknown>, key:string) => Object.fromEntries(Object.entries(value).filter(([k])=>k!==key))
const simulatedAudit = audit('simulated',{sample:'demo-1',attempts:[
  {product:'Lab EDR',action:'simulate_host_isolation',status:'simulated'}
]})
const rollbackAudit = audit('rolled_back',{sample:'demo-1',attempts:[
  {product:'Lab EDR',action:'release',status:'rolled_back'}
]})
const rolled = {...run,status:'rolled_back',undo:['simulate_host_isolation'],artifacts:[]}
const recorded = (runs:Record<string,unknown>, entries:unknown[]) => center({versions:[
  version({approved_by:'reviewer',runs,audit:[audit(),audit('approved',{actor:'reviewer'}),...entries]})
]})
const bad: [string,unknown][] = [
  ['Mix exact missing versions',{actor:'fixture',write:true,approve:false,samples:{}}],
  ['root null',null], ['root array',[]], ['root empty',{}],
  ['missing versions',without(known,'versions')], ['null versions',center({versions:null})],
  ['object versions',center({versions:{}})], ['null version row',badCenter(null)],
  ['missing samples',without(known,'samples')], ['null samples',center({samples:null})],
  ['empty samples',center({samples:{}})], ['array samples',center({samples:[]})],
  ['absent sample',center({samples:without(known.samples,'demo-2')})],
  ['non-tuple sample',center({samples:{...known.samples,'demo-1':{trigger:'alert'}}})],
  ['short sample',center({samples:{...known.samples,'demo-1':['alert','lab-a']}})],
  ['wrong trigger',center({samples:{...known.samples,'demo-1':['unknown','lab-a',90]}})],
  ['wrong score',center({samples:{...known.samples,'demo-1':['alert','lab-a','90']}})],
  ['NaN score',center({samples:{...known.samples,'demo-1':['alert','lab-a',NaN]}})],
  ['external sample',center({samples:{...known.samples,'not-demo':['alert','lab-a',90]}})],
  ['missing permission',without(known,'approve')], ['truthy permission',center({write:'true'})],
  ['incorrect approval permission',center({write:false,approve:true})],
  ['no actor',center({actor:null})], ['not simulation only',center({simulation_only:false})],
  ['invalid products',center({products:{simulate_host_isolation:{name:'Lab EDR'}}})],
  ['missing steps',badCenter(without(version(),'steps'))], ['null steps',badCenter(version({steps:null}))],
  ['empty steps',badCenter(version({steps:[]}))], ['object steps',badCenter(version({steps:{}}))],
  ['unknown step',badCenter(version({steps:[{action:'external',seconds:1,unavailable:false}]}))],
  ['invalid seconds',badCenter(version({steps:[{...step(),seconds:Infinity}]}))],
  ['invalid unavailable flag',badCenter(version({steps:[{...step(),unavailable:'false'}]}))],
  ['invalid plan id',badCenter(version({version:'1'}))],
  ['invalid book',badCenter(version({book:'outside'}))], ['invalid expiry',badCenter(version({expires:'never'}))],
  ['unsafe approval flag',badCenter(version({requires_approval:false}))],
  ['missing runs',badCenter(without(version(),'runs'))], ['null runs',badCenter(version({runs:null}))],
  ['array runs',badCenter(version({runs:[]}))], ['unknown run sample',badCenter(version({runs:{unknown:run}}))],
  ['null run',badRun(null)], ['missing timeline',badRun(without(run,'timeline'))],
  ['object timeline',badRun({...run,timeline:{}})], ['null timeline item',badRun({...run,timeline:[null]})],
  ['bad timeline offset',badRun({...run,timeline:[{...timelineStep(),offset_seconds:-1}]})],
  ['bad duration',badRun({...run,duration_seconds:'30'})], ['mismatched duration',badRun({...run,duration_seconds:0})],
  ['unknown run status',badRun({...run,status:'live'})], ['missing reasons',badRun(without(run,'reasons'))],
  ['unknown reason',badRun(skipped(['wrong']))], ['object reasons',badRun({...run,reasons:{}})],
  ['missing failure',badRun(without(failed(),'failure'))], ['bad failure receipt',badRun({...failed(),failure:{product:{},action:'simulate_host_isolation',status:'failed'}})],
  ['bad undo',badRun({...failed(),undo:{}})], ['bad artifacts',badRun({...run,artifacts:{}})],
  ['bad artifact row',badRun({...run,artifacts:[{id:'a',kind:'draft',state:'sent',sample:'demo-1',body:'fixture'}]})],
  ['missing audit',badCenter(without(version(),'audit'))], ['null audit',badCenter(version({audit:null}))],
  ['malformed audit row',badCenter(version({audit:[null]}))], ['bad audit action',badCenter(version({audit:[audit('unknown')]}))],
  ['bad audit attempts',badCenter(version({audit:[audit('simulated',{sample:'demo-1',attempts:{}})]}))],
  ['bad audit attempt row',badCenter(version({audit:[audit('simulated',{sample:'demo-1',attempts:[{product:'Lab EDR',action:{},status:'simulated'}]})]}))],
  ['run still simulated after rollback audit',recorded({'demo-1':run},[simulatedAudit,rollbackAudit])],
  ['rollback contradicts last audit',recorded({'demo-1':rolled},[simulatedAudit])],
  ['orphan run audit after reset',recorded({},[simulatedAudit,rollbackAudit])],
  ['sample audit only covers another run',recorded({'demo-1':run,'demo-3':skipped()},[
    audit('skipped',{sample:'demo-3',attempts:[]})
  ])],
  ['only an earlier version covers the sample',center({versions:[
    version({approved_by:'reviewer',runs:{'demo-1':run},audit:[audit(),simulatedAudit]}),
    version({version:2,approved_by:'reviewer',runs:{'demo-1':run},audit:[audit()]})
  ]})],
  ['duplicate version',center({versions:[version(),version()]})]
]
const badPreview: [string,unknown][] = [
 ['null',null], ['empty',{}], ['array',[]], ['missing sample',without(preview(),'demo-3')],
 ['unknown sample',{...preview(),foreign:run}], ['null run',preview(null)],
 ['missing timeline',preview(without(run,'timeline'))], ['invalid reasons',preview({...run,reasons:null})],
 ['invalid seconds',preview({...run,timeline:[{...timelineStep(),seconds:NaN}]})],
 ['invalid failure',preview(without(failed(),'failure'))],
 ['different action',preview(simulated([timelineStep('local_case')]))],
 ['different compensation',preview(simulated([{...timelineStep(),compensation:'unblock'}]))],
 ['different match reasons',preview(skipped())],
 ['invalid duration',preview({...run,duration_seconds:Infinity})],
 ['unexpected rolled back',preview({...run,status:'rolled_back',undo:['simulate_host_isolation'],artifacts:[]})]
]
it('accepts matching terminal evidence per sample and a fresh empty lab history',()=>{
  expect(isCenter(recorded({'demo-1':rolled,'demo-3':skipped()},[
    simulatedAudit,rollbackAudit,audit('skipped',{sample:'demo-3',attempts:[]})
  ]))).toBe(true)
  expect(isCenter(center())).toBe(true)
})

const lang = ['en','tr'] as const
const texts={
 en:{loadFailed:'Version history could not be loaded. Refresh to try again.',readStale:'Version history is out of date. Refresh the history before taking action.',invalidHistory:'Invalid version history response.',invalidPreview:'Invalid preview response.',invalidAck:'Invalid operation acknowledgement.',previewInvalid:'Preview failed. Refresh the history before taking action.',current:'Up to date',empty:'No versions yet.',refresh:'Refresh',propose:'Propose version',preview:'Preview',ready:'Preview ready',saved:'Saved',savedStale:'Saved. Version history is out of date. Refresh the history; do not repeat the operation.',unconfirmed:'Save not confirmed. Refresh the history before trying again.',unconfirmedStale:'Save not confirmed. History refresh failed; refresh again before repeating the operation.',cancel:'Cancel'},
 tr:{loadFailed:'Sürüm geçmişi yüklenemedi. Yenileyerek tekrar deneyin.',readStale:'Sürüm geçmişi güncel değil. İşlem yapmadan önce geçmişi yenileyin.',invalidHistory:'Geçersiz sürüm geçmişi yanıtı.',invalidPreview:'Geçersiz önizleme yanıtı.',invalidAck:'Geçersiz işlem onayı.',previewInvalid:'Önizleme başarısız. İşlem yapmadan önce geçmişi yenileyin.',current:'Güncel',empty:'Henüz sürüm yok.',refresh:'Yenile',propose:'Sürüm öner',preview:'Önizle',ready:'Önizleme hazır',saved:'Kaydedildi',savedStale:'Kaydedildi. Sürüm geçmişi güncel değil. Geçmişi yenileyin; işlemi tekrarlamayın.',unconfirmed:'Kayıt doğrulanamadı. Tekrar denemeden önce geçmişi yenileyin.',unconfirmedStale:'Kayıt doğrulanamadı. Geçmiş yenilenemedi; işlemi tekrarlamadan geçmişi yeniden yenileyin.',cancel:'İptal et'}
} as const
class Boundary extends Component<{children:ReactNode;crash:(error:Error)=>void},{failed:boolean}>{
  state={failed:false}
  static getDerivedStateFromError(){return {failed:true}}
  componentDidCatch(error:Error){this.props.crash(error)}
  render(){return this.state.failed?<p>TEST: render crashed</p>:this.props.children}
}
const renderFixture=async(language:typeof lang[number],request:(path:string,init?:RequestInit)=>Promise<unknown>)=>{
  const crash=vi.fn()
  const mute=vi.spyOn(console,'error').mockImplementation(()=>{})
  await act(async()=>{render(<Boundary crash={crash}><AutomationCenter language={language} apiRequest={request}/></Boundary>)})
  mute.mockRestore()
  expect(crash).not.toHaveBeenCalled()
  expect(screen.queryByText('TEST: render crashed')).toBeNull()
}
const press=async(name:string)=>{await act(async()=>{fireEvent.click(screen.getByRole('button',{name}))})}
const status=()=>screen.getByRole('status')
const disabled=(name:string)=> (screen.getByRole('button',{name}) as HTMLButtonElement).matches(':disabled')
const methods=(request:ReturnType<typeof vi.fn>)=>request.mock.calls.map(call=>call[1]?.method??'GET')

for(const language of lang){
  const t=texts[language]
  it(language+' rejects a stored simulation without sample audit and locks stale history',async()=>{
    const missing=recorded({'demo-1':run},[])
    const confirmed=recorded({'demo-1':run},[simulatedAudit])
    const request=vi.fn().mockResolvedValueOnce(known).mockResolvedValueOnce(missing)
      .mockResolvedValueOnce(confirmed)
    await renderFixture(language,request)
    await press(t.refresh)
    const label=language==='tr'?'Simüle edildi · 30 sn':'Simulated · 30 s'
    expect({
      shown:screen.queryByText(label)?.textContent,
      notice:status().textContent,
      locked:disabled(t.propose)
    }).toEqual({shown:undefined,notice:t.readStale,locked:true})
    expect(screen.getByRole('alert').textContent).toContain(t.invalidHistory)
    expect(screen.getByRole('heading',{name:/triage v1/})).toBeTruthy()
    expect(disabled(t.cancel)).toBe(true)
    await press(t.refresh)
    expect(screen.getByText(label)).toBeTruthy()
    expect(status().textContent).toContain(t.current)
    expect(disabled(t.propose)).toBe(false)
    expect(methods(request)).toEqual(['GET','GET','GET'])
  })
  it.each(bad)(language+' rejects malformed GET %s without crash, empty history or write controls',async(_name,value)=>{
    const request=vi.fn().mockResolvedValue(value)
    await renderFixture(language,request)
    expect(status().textContent).toContain(t.loadFailed)
    expect(screen.getByRole('alert').textContent).toContain(t.invalidHistory)
    expect(status().getAttribute('aria-live')).toBe('polite')
    expect(status().getAttribute('aria-atomic')).toBe('true')
    expect(screen.queryByText(t.empty)).toBeNull()
    expect(screen.queryByRole('button',{name:t.propose})).toBeNull()
    expect(disabled(t.refresh)).toBe(false)
    expect(methods(request)).toEqual(['GET'])
  })
  it.each(badPreview)(language+' rejects malformed preview %s and locks writes pending valid GET',async(_name,value)=>{
    const request=vi.fn().mockResolvedValueOnce(known).mockResolvedValueOnce(value).mockResolvedValueOnce(known)
    await renderFixture(language,request)
    await press(t.preview)
    expect(status().textContent).toContain(t.previewInvalid)
    expect(screen.getByRole('alert').textContent).toContain(t.invalidPreview)
    expect(screen.queryByText(t.ready)).toBeNull()
    expect(screen.getByRole('heading',{name:/triage v1/})).toBeTruthy()
    expect(disabled(t.propose)).toBe(true)
    expect(disabled(t.cancel)).toBe(true)
    fireEvent.submit(screen.getByRole('button',{name:t.propose}).closest('form')!)
    expect(methods(request)).toEqual(['GET','POST'])
    await press(t.refresh)
    expect(status().textContent).toContain(t.current)
    expect(disabled(t.propose)).toBe(false)
    expect(screen.queryByRole('alert')).toBeNull()
    expect(methods(request)).toEqual(['GET','POST','GET'])
  })
  it(language+' preserves prior history after bad GET, then unlocks only with a valid read',async()=>{
    const request=vi.fn().mockResolvedValueOnce(known).mockResolvedValueOnce(center({versions:null})).mockResolvedValueOnce(known)
    await renderFixture(language,request)
    await press(t.refresh)
    expect(status().textContent).toContain(t.readStale)
    expect(screen.getByRole('alert').textContent).toContain(t.invalidHistory)
    expect(screen.getByRole('heading',{name:/triage v1/})).toBeTruthy()
    expect(disabled(t.propose)).toBe(true)
    expect(disabled(t.cancel)).toBe(true)
    await press(t.refresh)
    expect(status().textContent).toContain(t.current)
    expect(disabled(t.propose)).toBe(false)
    expect(screen.queryByRole('alert')).toBeNull()
    expect(methods(request)).toEqual(['GET','GET','GET'])
  })
  it(language+' keeps acknowledged POST Saved but stale on malformed GET, and retries only GET',async()=>{
    const next=center({versions:[version(),version({version:2})]})
    const request=vi.fn().mockResolvedValueOnce(known).mockResolvedValueOnce({version:2})
      .mockResolvedValueOnce(without(known,'versions')).mockResolvedValueOnce(center({versions:null})).mockResolvedValueOnce(next)
    await renderFixture(language,request)
    await press(t.propose)
    expect(status().textContent).toContain(t.savedStale)
    expect(screen.getByRole('alert').textContent).toContain(t.invalidHistory)
    expect(screen.getByRole('heading',{name:/triage v1/})).toBeTruthy()
    expect(disabled(t.propose)).toBe(true)
    fireEvent.submit(screen.getByRole('button',{name:t.propose}).closest('form')!)
    expect(methods(request)).toEqual(['GET','POST','GET'])
    await press(t.refresh)
    expect(status().textContent).toContain(t.savedStale)
    expect(disabled(t.propose)).toBe(true)
    await press(t.refresh)
    expect(status().textContent).toContain(t.saved)
    expect(screen.getByRole('heading',{name:/triage v2/})).toBeTruthy()
    expect(disabled(t.propose)).toBe(false)
    expect(screen.queryByRole('alert')).toBeNull()
    expect(methods(request)).toEqual(['GET','POST','GET','GET','GET'])
  })
  it.each([null,undefined,{}, {version:1},{version:'2'},{status:'approved'}])(language+' never claims Saved without valid proposal acknowledgement %j',async ack=>{
    const request=vi.fn().mockResolvedValueOnce(known).mockResolvedValueOnce(ack)
      .mockResolvedValueOnce(without(known,'versions')).mockResolvedValueOnce(known)
    await renderFixture(language,request)
    await press(t.propose)
    expect(status().textContent).toContain(t.unconfirmed)
    expect(screen.getByRole('alert').textContent).toContain(t.invalidAck)
    expect(disabled(t.propose)).toBe(true)
    expect(methods(request)).toEqual(['GET','POST'])
    await press(t.refresh)
    expect(status().textContent).toContain(t.unconfirmedStale)
    expect(disabled(t.propose)).toBe(true)
    await press(t.refresh)
    expect(status().textContent).toContain(t.current)
    expect(disabled(t.propose)).toBe(false)
    expect(methods(request)).toEqual(['GET','POST','GET','GET'])
  })
  it(language+' rejects incorrect cancel acknowledgement', async()=>{
    const request=vi.fn().mockResolvedValueOnce(known).mockResolvedValueOnce({status:'approved'})
    await renderFixture(language,request)
    await press(t.cancel)
    expect(status().textContent).toContain(t.unconfirmed)
    expect(screen.getByRole('alert').textContent).toContain(t.invalidAck)
    expect(methods(request)).toEqual(['GET','POST'])
  })
  it(language+' accepts legitimately empty history and valid preview with all sample runs',async()=>{
    const request=vi.fn().mockResolvedValueOnce(center()).mockResolvedValueOnce(preview())
    await renderFixture(language,request)
    expect(status().textContent).toContain(t.current)
    expect(screen.getByText(t.empty)).toBeTruthy()
    await press(t.preview)
    expect(status().textContent).toContain(t.ready)
    expect(screen.getByText(/0–30.*simulate_host_isolation/)).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
    const tr = language === 'tr'
    const summary = screen.getByText(tr ? 'Simülasyon özeti' : 'Simulation summary')
    screen.getByText(tr ? 'Tamamlanan 1 · Atlanan 2 · Başarısız 0 · Zaman aşımı 0' : 'Completed 1 · Skipped 2 · Failed 0 · Timeout 0')
    fireEvent.change(screen.getByLabelText(tr ? 'En düşük puan' : 'Minimum score'), {target: {value:'91'}})
    expect(summary.isConnected).toBe(false)
    expect(screen.queryByText(t.ready)).toBeNull()
    expect(status().textContent).toBe(tr ? 'Taslak değişti. Önizlemeyi yenileyin.' : 'Draft changed. Preview again.')
    expect(methods(request)).toEqual(['GET','POST'])
  })
  it(language+' accepts backend case and draft artifacts, including the draft without sample',async()=>{
    const local=version({requires_approval:false,steps:[step('local_case',2),step('notification_draft',2)]})
    const current=center({versions:[local]})
    const result={...simulated([timelineStep('local_case',2),timelineStep('notification_draft',2,2)]),
      artifacts:[{id:'triage-1-demo-1-0',kind:'case',sample:'demo-1',state:'open'},
        {id:'triage-1-demo-1-1',kind:'draft',state:'unsent',body:'Synthetic review requested for demo-1'}]}
    const history=center({versions:[{...local,runs:{'demo-1':result,'demo-2':skipped(),'demo-3':skipped()},
      audit:[audit(),audit('simulated',{sample:'demo-1',attempts:[
        {product:'Local',action:'local_case',status:'simulated'},
        {product:'Local',action:'notification_draft',status:'simulated'}
      ]}),audit('skipped',{sample:'demo-2',attempts:[]}),audit('skipped',{sample:'demo-3',attempts:[]})]}]})
    const request=vi.fn().mockResolvedValueOnce(current).mockResolvedValueOnce(result).mockResolvedValueOnce(history)
    await renderFixture(language,request)
    await act(async()=>{fireEvent.click(screen.getAllByRole('button',{name:language==='tr'?'Simüle et':'Simulate'})[0])})
    expect(status().textContent).toContain(t.saved)
    expect(screen.getByText(/triage-1-demo-1-0 · open/)).toBeTruthy()
    expect(screen.getByText(/triage-1-demo-1-1 · unsent/)).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(methods(request)).toEqual(['GET','POST','GET'])
  })
  it(language+' uses real HTTP adapter with synthetic HTTP200 missing versions and GET retry',async()=>{
    const fetcher=vi.fn().mockResolvedValueOnce(Response.json(without(known,'versions')))
      .mockResolvedValueOnce(Response.json(center()))
    vi.stubGlobal('fetch',fetcher)
    const crash=vi.fn()
    await act(async()=>{render(<Boundary crash={crash}><AutomationCenter language={language} apiRequest={api}/></Boundary>)})
    expect(crash).not.toHaveBeenCalled()
    expect(status().textContent).toContain(t.loadFailed)
    expect(screen.queryByText(t.empty)).toBeNull()
    await press(t.refresh)
    expect(screen.getByText(t.empty)).toBeTruthy()
    expect(fetcher.mock.calls.map(([url,init])=>[url,init.method??'GET'])).toEqual([
      ['/api/v1/automation','GET'],['/api/v1/automation','GET']
    ])
  })
}
