import {act,cleanup,render,screen,within} from '@testing-library/react'
import {afterEach,expect,it,vi} from 'vitest'
import BentoOverview from './BentoOverview'
import {translate} from '../../i18n'
vi.mock('../../SystemHealth',()=>({default:()=>null}))
afterEach(()=>{cleanup();vi.unstubAllGlobals();vi.useRealTimers()})
const tick=(ms=0)=>act(async()=>{await vi.advanceTimersByTimeAsync(ms)})
const metrics=['Events ingested','Findings to review','Open cases']
const good={event_count:73,detection_count:0,open_cases:9}
function install(summary:()=>Response, failing=()=>false) {
  vi.useFakeTimers()
  vi.stubGlobal('fetch',vi.fn(async (url:string)=>{
    if(url.endsWith('/dashboard/summary')) return summary()
    if(url.includes('/ingest/live/sessions')||url.endsWith('/cases/responses/recent'))
      return failing()?Response.json({}, {status:503}):Response.json(url.includes('/sessions')?[]:{items:[]})
    if(url.includes('/detections?'))return failing()?Response.json({}, {status:503}):Response.json({items:[{id:'synthetic-01',title:'lab finding',severity:'high',created_at:'2025-02-02T00:00:00Z'}]})
    if(url.endsWith('/ready')) return Response.json({status:'ready',database:true,redis:true})
    return Response.json({items:[]})
  }))
}
for(const language of ['en','tr'] as const){
  const tr=language==='tr'
  const mount=()=>render(<BentoOverview language={language} setSection={vi.fn()} setError={vi.fn()}/>)
  const card=(label:string)=>screen.getByText(translate(label,language),{selector:'.bento-metric small'}).closest('.bento-metric')!
  const val=(label:string)=>card(label).querySelector('strong')!.textContent
  it(language+' independent invalid range does not impersonate a valid count',async()=>{
    install(()=>Response.json({event_count:-8,detection_count:7.25,open_cases:9007199254740992}))
    mount();await tick(1000)
    for(const label of metrics){expect(val(label)).toBe('—');expect(card(label).textContent).toContain(tr?'Sayı alınamadı':'Count unavailable')}
  })
  it(language+' exact zero and valid siblings remain accurate through partial refresh',async()=>{
    let n=0
    install(()=>Response.json(++n===1?good:{event_count:0,detection_count:-9,open_cases:17}))
    mount();await tick(1000)
    expect(metrics.map(val)).toEqual(['73','0','9'])
    await tick(16000)
    expect(metrics.map(val)).toEqual(['0','—','17'])
  })
  it(language+' sensor feed failure must be distinguished from confirmed empty',async()=>{
    install(()=>Response.json(good),()=>true)
    mount();await tick(1000)
    const button=screen.getByRole('button',{name:translate('Sensors reporting',language)+': '+translate('open',language)})
    const description=document.getElementById(button.getAttribute('aria-describedby')!)!.textContent
    expect(description).not.toBe('0')
  })
  it(language+' response feed failure must not claim no response actions',async()=>{
    install(()=>Response.json(good),()=>true)
    mount();await tick(1000)
    const section=screen.getByRole('region',{name:translate('Recent response actions',language)})
    expect(section.textContent).not.toContain(translate('No response actions yet.',language))
  })
  it(language+' retained risk needs its own freshness context after failure',async()=>{
    let unavailable=false
    install(()=>Response.json(good),()=>unavailable)
    mount();await tick(1000)
    const region=screen.getByRole('region',{name:translate('Threat pulse and risk',language)})
    expect(within(region).getByRole('meter').getAttribute('aria-valuenow')).toBe('20')
    unavailable=true;await tick(15000)
    expect(within(region).getByRole('meter').getAttribute('aria-valuenow')).toBe('20')
    expect(region.textContent).toMatch(tr?/güncel değil|son doğrulanan|akış kesildi/i:/stale|last confirmed|feed unavailable/i)
    expect(within(region).getByRole('meter',{name:translate('Risk index',language)+' · '+(tr?'Son doğrulanan veriler (güncel değil)':'Last confirmed data (not current)')})).toBeTruthy()
  })
}

for(const language of ['en','tr'] as const){
  const tr=language==='tr'
  const local=(s:string)=>translate(s,language)
  const missing=tr?'Akış alınamadı':'Feed unavailable'
  const past=tr?'Son doğrulanan veriler (güncel değil)':'Last confirmed data (not current)'
  it(language+' independently retained sensor/action feed values are labeled stale and recover in place',async()=>{
    vi.useFakeTimers()
    let phase='loaded'
    vi.stubGlobal('fetch',vi.fn(async(url:string)=>{
      if(url.endsWith('/dashboard/summary'))return Response.json(good)
      if(url.includes('/ingest/live/sessions')){
        if(phase==='failed')return Response.json({}, {status:503})
        if(phase==='malformed')return Response.json([null])
        return Response.json(phase==='empty'?[]:[{id:'sensor-fixture',state:'online',host_name:'Fixture-C'}])
      }
      if(url.endsWith('/cases/responses/recent')){
        if(phase==='failed')return Response.json({}, {status:503})
        if(phase==='malformed')return Response.json({items:[{}]})
        return Response.json({items:phase==='empty'?[]:[{id:'response-fixture',status:'proposed',action_type:'isolate_host',target:'synthetic.invalid'}]})
      }
      return Response.json({items:[]})
    }))
    render(<BentoOverview language={language} setSection={vi.fn()} setError={vi.fn()}/>)
    await tick(1000)
    const sensorBtn=screen.getByRole('button',{name:local('Sensors reporting')+': '+local('open'),description:'1'})
    sensorBtn.focus()
    const sensor=screen.getByRole('region',{name:local('Live sensor health')})
    const responses=screen.getByRole('region',{name:local('Recent response actions')})
    expect(sensor.textContent).toContain('Fixture-C')
    expect(responses.textContent).toContain('synthetic.invalid')
    phase='failed';await tick(15000)
    expect(sensor.textContent).toContain(past)
    expect(responses.textContent).toContain(past)
    expect(sensor.textContent).toContain('Fixture-C')
    expect(responses.textContent).toContain('synthetic.invalid')
    expect(screen.getByRole('button',{name:local('Sensors reporting')+': '+local('open'),description:'1 · '+past})).toBe(sensorBtn)
    phase='malformed';await tick(15000)
    expect(sensor.textContent).toContain(past)
    expect(responses.textContent).toContain(past)
    expect(sensor.textContent).toContain('Fixture-C')
    expect(responses.textContent).toContain('synthetic.invalid')
    phase='empty';await tick(15000)
    expect(screen.getByRole('button',{name:local('Sensors reporting')+': '+local('open'),description:'0'})).toBe(sensorBtn)
    expect(document.activeElement).toBe(sensorBtn)
    expect(sensor.textContent).toContain(local('No sensor is currently reporting'))
    expect(responses.textContent).toContain(local('No response actions yet.'))
    expect(sensor.textContent).not.toContain(past)
    expect(responses.textContent).not.toContain(missing)
  })
}

for(const language of ['en','tr'] as const){
  const tr=language==='tr'
  const local=(s:string)=>translate(s,language)
  it(language+' pending independent feeds display unknown, not confirmed empty',async()=>{
    vi.useFakeTimers()
    let resolveSensors!:(r:Response)=>void
    let resolveActions!:(r:Response)=>void
    let resolveDetections!:(r:Response)=>void
    const pendingSensors=new Promise<Response>(r=>resolveSensors=r)
    const pendingActions=new Promise<Response>(r=>resolveActions=r)
    const pendingDetections=new Promise<Response>(r=>resolveDetections=r)
    vi.stubGlobal('fetch',vi.fn(async(url:string)=>{
      if(url.endsWith('/dashboard/summary'))return Response.json(good)
      if(url.includes('/ingest/live/sessions'))return pendingSensors
      if(url.endsWith('/cases/responses/recent'))return pendingActions
      if(url.includes('/detections?'))return pendingDetections
      return Response.json({items:[]})
    }))
    render(<BentoOverview language={language} setSection={vi.fn()} setError={vi.fn()}/>)
    await tick(1000)
    const loading=tr?'Veriler yükleniyor…':'Loading feed…'
    const button=screen.getByRole('button',{name:local('Sensors reporting')+': '+local('open'),description:loading})
    const responseRegion=screen.getByRole('region',{name:local('Recent response actions')})
    const riskRegion=screen.getByRole('region',{name:local('Threat pulse and risk')})
    expect(responseRegion.textContent).toContain(loading)
    expect(riskRegion.textContent).toContain(loading)
    expect(within(riskRegion).queryByRole('meter')).toBeNull()
    await act(async()=>{
      resolveSensors(Response.json([]))
      resolveActions(Response.json({items:[]}))
      resolveDetections(Response.json({items:[]}))
    })
    expect(screen.getByRole('button',{name:local('Sensors reporting')+': '+local('open'),description:'0'})).toBe(button)
    expect(responseRegion.textContent).toContain(local('No response actions yet.'))
    expect(within(riskRegion).getByRole('meter').getAttribute('aria-valuenow')).toBe('0')
  })
}

for(const language of ['en','tr'] as const){
 it(language+' scopes reporting count to latest sessions and distinguishes stopped/stale/unknown',async()=>{
  vi.useFakeTimers()
  const sessions=['online','stopped','stale','unknown'].map((state,i)=>({id:'s'+i,state,host_name:'Fixture-'+state}))
  vi.stubGlobal('fetch',vi.fn(async(url:string)=>{
   if(url.endsWith('/dashboard/summary'))return Response.json(good)
   if(url.includes('/ingest/live/sessions'))return Response.json(sessions)
   if(url.endsWith('/ready'))return Response.json({status:'ready',database:true,redis:true})
   return Response.json({items:[]})
  }))
  render(<BentoOverview language={language} setSection={vi.fn()} setError={vi.fn()}/>)
  await tick(1000)
  const tr=language==='tr'
  expect(screen.getByText(tr?'Son 25 oturumla sınırlı':'Limited to the latest 25 sessions')).toBeTruthy()
  const sensor=screen.getByRole('region',{name:translate('Live sensor health',language)})
  expect(sensor.textContent).toContain(tr?'Durduruldu':'Stopped')
  expect(sensor.textContent).toContain(tr?'Güncel sinyal doğrulanamadı':'Current signal unverified')
  expect(sensor.textContent).toContain(tr?'Durum bilinmiyor':'Status unknown')
 })
}
