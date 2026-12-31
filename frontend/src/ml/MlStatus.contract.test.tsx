// @vitest-environment jsdom
import { Component, type ReactNode } from 'react'
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { api } from '../services/http'
import MlStatus from './MlStatus'

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks() })

const row = { precision:.25, recall:.5, f1:.333, fpr:.125, fp:3 }
const report = { periods:{test:{entities:24}}, methods:{forest:row} }
const current = { status:'loaded', version:'iforest-v1', production_approved:false, benchmark:report }
const languages = ['en','tr'] as const
const text = {
  en:{ live:'ML status', runtime:'loaded iforest-v1', unavailable:'Benchmark unavailable', invalid:'Invalid benchmark data.',
    missing:'Status unavailable', retry:'Refresh', checking:'Checking…', refreshing:'Refreshing…',
    staleModel:'Last available runtime status (not current)', staleReport:'Last valid benchmark (not current)',
    entities:'Synthetic test · entities', fp:'False positives', disabled:'disabled',
    instruction:'Refresh to try again.', lab:'loaded lab-counts-v1' },
  tr:{ live:'ML durumu', runtime:'Model yüklendi iforest-v1', unavailable:'Ölçüm yok', invalid:'Geçersiz ölçüm verisi.',
    missing:'Durum alınamadı', retry:'Yenile', checking:'Kontrol ediliyor…', refreshing:'Yenileniyor…',
    staleModel:'Son alınan model durumu (güncel değil)', staleReport:'Son geçerli ölçüm (güncel değil)',
    entities:'Sentetik sınama · varlık sayısı', fp:'Yanlış alarm', disabled:'Kapalı',
    instruction:'Yeniden denemek için yenileyin.', lab:'Model yüklendi lab-counts-v1' }
} as const

// Observe a render crash without letting one malformed response abort the rest of the matrix.
class Boundary extends Component<{ children:ReactNode; crash:(error:Error)=>void }, { failed:boolean }> {
  state = {failed:false}
  static getDerivedStateFromError() { return {failed:true} }
  componentDidCatch(error:Error) { this.props.crash(error) }
  render() { return this.state.failed ? <p>TEST: render crashed</p> : this.props.children }
}
const mount = async (language:typeof languages[number], value:unknown) => {
  const request = vi.fn().mockResolvedValue(value)
  const crash = vi.fn()
  // React logs the deliberately exercised error-boundary path on the RED implementation.
  const consoleError = vi.spyOn(console,'error').mockImplementation(()=>{})
  await act(async () => { render(<Boundary crash={crash}><MlStatus language={language} apiRequest={request}/></Boundary>) })
  consoleError.mockRestore()
  expect(crash).not.toHaveBeenCalled()
  expect(screen.queryByText('TEST: render crashed')).toBeNull()
  expect(request).toHaveBeenCalledExactlyOnceWith('/ml/status')
  return request
}
const noScores = () => {
  expect(screen.queryByText(/Precision/)).toBeNull()
  expect(screen.queryByText(/FPR/)).toBeNull()
}
const malformed: [string,unknown][] = [
  ['empty object',{}], ['array',[]], ['boolean',true], ['string','fixture'],
  ['missing methods',{periods:report.periods}], ['missing periods',{methods:report.methods}],
  ...[null,[],{}, {test:null},{test:{}}].map((p,i):[string,unknown]=>['periods '+i,{...report,periods:p}]),
  ...[null,true,'24',-1,0,1.5,Number.NaN,Number.POSITIVE_INFINITY,Number.MAX_SAFE_INTEGER+1]
    .map((entities,i):[string,unknown]=>['entities '+i,{...report,periods:{test:{entities}}}]),
  ...[null,false,[],{}, {' ':row},{tree:null},{tree:[]}]
    .map((methods,i):[string,unknown]=>['methods '+i,{...report,methods}]),
  ['extra JSON numeric overflow',JSON.parse(JSON.stringify(report).replace(/}$/, ',"extra":1e999}'))]
]
for(const field of Object.keys(row) as (keyof typeof row)[]) {
  for(const [name,value] of [
    ['null',null],['boolean',false],['string','0'],['array',[]],['object',{}],
    ['negative',-1],['out of range',field==='fp'? .5 : 1.1],['NaN',NaN],['Infinity',Infinity],['-Infinity',-Infinity]
  ] as [string,unknown][]) {
    malformed.push([field+' '+name,{...report,methods:{forest:row,tree:{...row,[field]:value}}}])
  }
  const incomplete:Partial<typeof row> = {...row}
  delete incomplete[field]
  malformed.push([field+' missing',{...report,methods:{forest:row,tree:incomplete}}])
}
malformed.push(['FP exceeds test entities',{...report,methods:{forest:{...row,fp:25}}}])
malformed.push(['unsafe FP integer',{...report,methods:{forest:{...row,fp:Number.MAX_SAFE_INTEGER+1}}}])

for(const language of languages) {
  const t=text[language]
  it(language+' uses the shared themed control and a touch-sized refresh target',async ()=>{
    await mount(language,current)
    const button=screen.getByRole('button',{name:t.retry})
    expect(button.classList.contains('secondary')).toBe(true)
    expect(button.style.minHeight).toBe('44px')
  })
  it.each(malformed)(language+' rejects malformed benchmark %s without partial metrics',async (_name,benchmark)=>{
    await mount(language,{...current,benchmark})
    expect(screen.getByText(t.runtime)).toBeTruthy()
    expect(screen.getByText(t.unavailable)).toBeTruthy()
    expect(screen.getByRole('alert').textContent).toContain(t.invalid)
    expect(screen.getByRole('alert').textContent).toContain(t.instruction)
    noScores()
  })

  it(language+' preserves valid all-zero scores and nonempty methods, including inherited-looking method names',async ()=>{
    const zero={precision:0,recall:0,f1:0,fpr:0,fp:0}
    await mount(language,{...current,benchmark:{...report,methods:Object.fromEntries([
      ['forest',row],['constructor',zero],['__proto__',zero]
    ]),extra:{metadata:['offline']}}})
    expect(screen.getByText(t.runtime)).toBeTruthy()
    expect(screen.getByText(t.entities+' 24')).toBeTruthy()
    expect(screen.getByText('constructor')).toBeTruthy()
    expect(screen.getByText('__proto__')).toBeTruthy()
    expect(screen.getByText('constructor').parentElement!.textContent).toContain(t.fp+' 0')
    expect(screen.getByText('constructor').parentElement!.textContent).toContain((0).toLocaleString(language,{style:'percent',maximumFractionDigits:2}))
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it(language+' treats explicit null as unavailable, not as invalid or a zero score',async ()=>{
    await mount(language,{...current,benchmark:null})
    expect(screen.getByText(t.runtime)).toBeTruthy()
    expect(screen.getByText(t.unavailable)).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
    noScores()
  })
  it(language+' missing benchmark is not a successful metric report',async ()=>{
    await mount(language,{status:'loaded',version:'iforest-v1',production_approved:false})
    expect(screen.getByText(t.runtime)).toBeTruthy()
    expect(screen.getByText(t.unavailable)).toBeTruthy()
    expect(screen.getByRole('alert').textContent).toContain(t.invalid)
    noScores()
  })
  it.each([null,[],{}, {status:null},{status:'scored',benchmark:report},
    {...current,status:'unknown'}, {...current,version:{}}, {...current,production_approved:true}]
  )(language+' rejects an invalid runtime envelope %j',async value=>{
    await mount(language,value)
    expect(screen.getByRole('status',{name:t.live}).textContent).toContain(t.missing)
    expect(screen.queryByText(t.runtime)).toBeNull()
    noScores()
  })
  it(language+' lab runtime cannot display a non-null synthetic benchmark as current',async ()=>{
    await mount(language,{...current,version:'lab-counts-v1'})
    expect(screen.getByText(t.lab)).toBeTruthy()
    expect(screen.getByText(t.unavailable)).toBeTruthy()
    noScores()
  })
}
const deferred = () => {
  let resolve!: (value:unknown)=>void
  let reject!: (reason:Error)=>void
  const promise = new Promise<unknown>((yes,no)=>{resolve=yes;reject=no})
  return {promise,resolve,reject}
}

for(const language of languages) {
  const t=text[language]
  it(language+' retains stale runtime/report across loading and 5xx, then shows current data after GET-only recovery', async()=>{
    const first=deferred(), retry=deferred(), recovery=deferred()
    const request=vi.fn().mockReturnValueOnce(first.promise).mockReturnValueOnce(retry.promise).mockReturnValueOnce(recovery.promise)
    render(<MlStatus language={language} apiRequest={request}/>)
    const live=screen.getByRole('status',{name:t.live})
    expect(live.textContent).toContain(t.checking)
    expect(live.getAttribute('aria-live')).toBe('polite')
    expect(live.getAttribute('aria-atomic')).toBe('true')
    expect((screen.getByRole('button',{name:t.retry}) as HTMLButtonElement).disabled).toBe(true)
    expect(screen.queryByText(t.unavailable)).toBeNull()
    noScores()
    await act(async()=>{first.resolve(current);await first.promise})
    expect(live.textContent).toContain(t.runtime)
    expect(screen.getByText(t.entities+' 24')).toBeTruthy()
    fireEvent.click(screen.getByRole('button',{name:t.retry}))
    expect(live.textContent).toContain(t.refreshing)
    expect(screen.getByText(t.staleModel)).toBeTruthy()
    expect(screen.getByText(t.staleReport)).toBeTruthy()
    await act(async()=>{retry.reject(new Error('503'));await retry.promise.catch(()=>{})})
    expect(live.textContent).toContain(t.missing)
    expect(screen.getByText(t.staleModel)).toBeTruthy()
    expect(screen.getByText(t.staleReport)).toBeTruthy()
    expect(screen.getByText(t.runtime)).toBeTruthy()
    expect(screen.getByText(t.entities+' 24')).toBeTruthy()
    fireEvent.click(screen.getByRole('button',{name:t.retry}))
    await act(async()=>{recovery.resolve({status:'disabled',version:null,benchmark:null,production_approved:false});await recovery.promise})
    expect(live.textContent).toContain(t.disabled)
    expect(screen.getByText(t.unavailable)).toBeTruthy()
    expect(screen.queryByText(t.staleModel)).toBeNull()
    expect(screen.queryByText(t.staleReport)).toBeNull()
    noScores()
    expect(request.mock.calls).toEqual([['/ml/status'],['/ml/status'],['/ml/status']])
  })

  it(language+' updates runtime even if benchmark is malformed and retains only a labeled prior complete report', async()=>{
    const request=vi.fn().mockResolvedValueOnce(current)
      .mockResolvedValueOnce({status:'invalid',version:null,benchmark:{...report,methods:{forest:{...row,precision:null}}}})
      .mockResolvedValueOnce({...current,benchmark:null})
    render(<MlStatus language={language} apiRequest={request}/>)
    await screen.findByText(t.runtime)
    fireEvent.click(screen.getByRole('button',{name:t.retry}))
    await screen.findByText(t.unavailable)
    expect(screen.getByRole('status',{name:t.live}).textContent).toContain(language==='tr'?'Geçersiz model':'invalid')
    expect(screen.queryByText(t.staleModel)).toBeNull()
    expect(screen.getByText(t.staleReport)).toBeTruthy()
    expect(screen.getByText(t.entities+' 24')).toBeTruthy()
    expect(screen.getByRole('alert').textContent).toContain(t.invalid)
    fireEvent.click(screen.getByRole('button',{name:t.retry}))
    await screen.findByText(t.runtime)
    expect(screen.queryByText(t.staleReport)).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
    noScores()
  })

  it(language+' retains the last valid snapshot after a malformed runtime envelope, without claiming current status',async()=>{
    const request=vi.fn().mockResolvedValueOnce(current).mockResolvedValueOnce({})
    render(<MlStatus language={language} apiRequest={request}/>)
    await screen.findByText(t.runtime)
    fireEvent.click(screen.getByRole('button',{name:t.retry}))
    await screen.findByText(t.missing)
    expect(screen.getByText(t.staleModel)).toBeTruthy()
    expect(screen.getByText(t.staleReport)).toBeTruthy()
    expect(screen.getByText(t.runtime)).toBeTruthy()
    expect(screen.getByText(t.entities+' 24')).toBeTruthy()
  })

  it(language+' rejects a JSON numeric overflow through the real HTTP adapter',async()=>{
    const raw=JSON.stringify(current).replace('"precision":0.25','"precision":1e999')
    const fetcher=vi.fn().mockResolvedValue(new Response(raw,{headers:{'Content-Type':'application/json'}}))
    vi.stubGlobal('fetch',fetcher)
    render(<MlStatus language={language} apiRequest={api}/>)
    await screen.findByText(t.unavailable)
    expect(screen.getByText(t.runtime)).toBeTruthy()
    expect(screen.getByRole('alert').textContent).toContain(t.invalid)
    noScores()
  })

  it(language+' clears a previous benchmark on a valid lab runtime null contract',async()=>{
    const request=vi.fn().mockResolvedValueOnce(current)
      .mockResolvedValueOnce({...current,version:'lab-counts-v1',benchmark:null})
    render(<MlStatus language={language} apiRequest={request}/>)
    await screen.findByText(t.runtime)
    fireEvent.click(screen.getByRole('button',{name:t.retry}))
    await screen.findByText(t.lab)
    expect(screen.getByText(t.unavailable)).toBeTruthy()
    expect(screen.queryByText(t.staleReport)).toBeNull()
    noScores()
  })

  it.each([403,503])(language+' uses the real HTTP adapter with synthetic %s then retries GET only',async code=>{
    const fetcher=vi.fn().mockResolvedValueOnce(Response.json({error:{message:'fixture'}},{status:code}))
      .mockResolvedValueOnce(Response.json(current))
    vi.stubGlobal('fetch',fetcher)
    render(<MlStatus language={language} apiRequest={api}/>)
    await screen.findByText(t.missing)
    expect(screen.getByRole('status',{name:t.live}).textContent).toContain(t.missing)
    expect(screen.getByText(t.instruction)).toBeTruthy()
    noScores()
    fireEvent.click(screen.getByRole('button',{name:t.retry}))
    await screen.findByText(t.runtime)
    expect(screen.getByText(t.entities+' 24')).toBeTruthy()
    expect(fetcher.mock.calls.map(([url,init])=>[url,init.method??'GET'])).toEqual([
      ['/api/v1/ml/status','GET'],['/api/v1/ml/status','GET']
    ])
  })
}

it('does not commit a late result from a replaced adapter and translates the current pending state',async()=>{
  const old=deferred(), next=deferred()
  const request1=vi.fn().mockReturnValue(old.promise),request2=vi.fn().mockReturnValue(next.promise)
  const {rerender}=render(<MlStatus language="en" apiRequest={request1}/>)
  rerender(<MlStatus language="tr" apiRequest={request2}/>)
  expect(screen.getByText(text.tr.checking)).toBeTruthy()
  await act(async()=>{old.resolve(current);await old.promise})
  expect(screen.getByText(text.tr.checking)).toBeTruthy()
  noScores()
  await act(async()=>{next.resolve({status:'untrusted',version:null,benchmark:null});await next.promise})
  expect(within(screen.getByRole('status',{name:text.tr.live})).getByText('Güven doğrulanamadı')).toBeTruthy()
  expect(screen.getByText(text.tr.unavailable)).toBeTruthy()
})

for (const language of languages){
 it(language+' distinguishes synthetic test period from unknown measurement date',async()=>{
  const t=language==='tr'
  await mount(language,{...current,benchmark:{...report,periods:{test:{entities:24,start:'2026-11-14T12:00:00Z',end:'2026-11-14T13:59:59Z'}}}})
  expect(screen.getByText(t?'Ölçüm tarihi bilinmiyor.':'Measurement date unknown.')).toBeTruthy()
  expect(screen.getByText(t?'Sentetik sınama dönemi: 2026-11-14T12:00:00.000Z – 2026-11-14T13:59:59.000Z':'Synthetic test period: 2026-11-14T12:00:00.000Z – 2026-11-14T13:59:59.000Z')).toBeTruthy()
 })
 it(language+' does not infer the measurement or test date from absent period dates',async()=>{
  const t=language==='tr'
  await mount(language,current)
  expect(screen.getByText(t?'Ölçüm tarihi bilinmiyor.':'Measurement date unknown.')).toBeTruthy()
  expect(screen.queryByText(/Synthetic test period:|Sentetik sınama dönemi:/)).toBeNull()
 })
}

for(const language of languages){
 it.each([
  ['2026-11-15T00:00:00Z','2026-11-14T00:00:00Z'],
  ['2026-02-30T00:00:00Z','2026-03-02T00:00:00Z'],
  ['not a date','2026-11-14T00:00:00Z']
 ])(language+' does not display invalid synthetic date range %s -> %s',async(start,end)=>{
  await mount(language,{...current,benchmark:{...report,periods:{test:{entities:24,start,end}}}})
  expect(screen.queryByText(/Synthetic test period:|Sentetik sınama dönemi:/)).toBeNull()
  expect(screen.getByText(language==='tr'?'Ölçüm tarihi bilinmiyor.':'Measurement date unknown.')).toBeTruthy()
 })
}
