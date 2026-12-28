import React from 'react'
import {afterEach, expect, it, vi} from 'vitest'
import {act, cleanup, render, screen, within} from '@testing-library/react'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'

class Boundary extends React.Component<{children:React.ReactNode},{failed:boolean}> {
  state={failed:false}
  static getDerivedStateFromError(){return {failed:true}}
  render(){return this.state.failed?<p>React render failed</p>:this.props.children}
}

const user={id:'00000000-0000-4000-8000-000000000001',organization_id:'00000000-0000-4000-8000-000000000002',email:'fixture@example.invalid',full_name:'Fixture',roles:['analyst'],is_active:true}
const event={id:'00000000-0000-4000-8000-000000000003',event_time:'2026-12-28T09:00:00Z',event_type:'net.conn',severity:'informational',host_id:'fixture-device',attributes:{}}
const page=(items:unknown[],total:unknown)=>({items,total,page:1,page_size:100})
const invalid: [string,unknown][]=[
  ['missing items',{total:0,page:1,page_size:100}],
  ['missing total',{items:[],page:1,page_size:100}],
  ['null items',{...page([],0),items:null}],
  ['string total',page([],'0')],
  ['negative total',page([],-1)],
  ['fractional total',page([],0.5)],
  ['wrong page',{...page([],0),page:2}],
  ['missing page size',{items:[],total:0,page:1}],
  ['non-object row',page([null],1)],
  ['bad event type',page([{...event,event_type:{name:'bad'}}],1)],
  ['invalid timestamp',page([{...event,event_time:'not-a-time'}],1)],
  ['missing identity',page([{...event,id:undefined}],1)],
  ['non-string source',page([{...event,source_name:{bad:true}}],1)],
  ['mismatched total',page([event],0)],
]
afterEach(()=>{
  cleanup();vi.useRealTimers();vi.restoreAllMocks();vi.unstubAllGlobals()
  localStorage.clear();history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')
})
const tick=(ms=0)=>act(async()=>{await vi.advanceTimersByTimeAsync(ms)})
function mount(language:string,reply:()=>unknown){
  vi.useFakeTimers()
  localStorage.setItem('sentinel-language',language)
  history.replaceState(null,'','#/events')
  vi.stubGlobal('fetch',vi.fn(async(url:string)=>{
    if(url==='/api/v1/auth/refresh')return Response.json({access_token:'fixture',user})
    if(url.startsWith('/api/v1/events?'))return Response.json(reply())
    if(url.startsWith('/api/v1/detections?'))return Response.json({items:[],total:0})
    if(url==='/api/v1/cases/pending-approvals')return Response.json({items:[],waiting_for_me:0})
    return Response.json({}, {status:503})
  }))
  render(<Boundary><App/></Boundary>)
}
for(const lang of ['tr','en']){
  const tr=lang==='tr'
  const chart=()=>screen.getByRole('region',{name:tr?'Olay analizi':'Event analysis'})
  const error=tr?'Grafik verisi alınamadı':'Chart data unavailable'
  const stale=tr?'Son doğrulanan grafik':'Last confirmed chart'
  it.each(invalid)(lang+' refuses malformed HTTP 200: %s',async(_name,payload)=>{
    mount(lang,()=>payload)
    await tick()
    expect(screen.queryByText('React render failed')).toBeNull()
    expect(within(chart()).getByRole('alert').textContent).toContain(error)
    expect(chart().textContent).not.toContain('0 / 0')
    expect(chart().querySelector('figure')).toBeNull()
  })
  it(lang+' retains the last confirmed rows/chart on malformed silent refresh and accepts a true empty page after recovery',async()=>{
    let result:unknown=page([event],2)
    mount(lang,()=>result)
    await tick()
    expect(chart().textContent).toContain('1 / 2')
    expect(chart().querySelector('figure')).not.toBeNull()
    result={total:0,page:1,page_size:100}
    await tick(5000)
    expect(chart().textContent).toContain(stale)
    expect(chart().textContent).toContain('1 / 2')
    expect(chart().querySelector('figure')).not.toBeNull()
    expect(chart().textContent).not.toContain('0 / 0')
    result=page([],0)
    await tick(5000)
    expect(chart().textContent).not.toContain(stale)
    expect(chart().textContent).toContain('0 / 0')
    expect(chart().querySelector('figure')).toBeNull()
  })
}
