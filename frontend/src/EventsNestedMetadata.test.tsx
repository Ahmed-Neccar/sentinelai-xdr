import React from 'react'
import {afterEach, expect, it, vi} from 'vitest'
import {act, cleanup, fireEvent, render, screen, within} from '@testing-library/react'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'

class Boundary extends React.Component<{children: React.ReactNode},{error:boolean}> {
  state={error:false}
  static getDerivedStateFromError(){return {error:true}}
  render(){return this.state.error?<p>Nested event render failed</p>:this.props.children}
}
const identity={id:'00000000-0000-4000-8000-000000000051',organization_id:'00000000-0000-4000-8000-000000000052',email:'nested@example.invalid',full_name:'Nested fixture',roles:['analyst'],is_active:true}
const event={id:'00000000-0000-4000-8000-000000000053',event_time:'2026-12-28T10:00:00Z',event_type:'process.start',severity:'informational',host_id:'nested-fixture-device'}
afterEach(()=>{
  cleanup();vi.useRealTimers();vi.restoreAllMocks();vi.unstubAllGlobals()
  localStorage.clear();history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')
})
async function mount(lang:string,value:unknown,eventType='process.start'){
  vi.useFakeTimers()
  localStorage.setItem('sentinel-language',lang)
  history.replaceState(null,'','#/events')
  vi.stubGlobal('fetch',vi.fn(async(url:string)=>{
    if(url==='/api/v1/auth/refresh')return Response.json({access_token:'synthetic',user:identity})
    if(url.startsWith('/api/v1/events?'))return Response.json({items:[{...event,event_type:eventType,attributes:{process_name:value,parent_process_name:'parent.exe'}}],total:1,page:1,page_size:100})
    if(url.startsWith('/api/v1/detections?'))return Response.json({items:[],total:0})
    if(url==='/api/v1/cases/pending-approvals')return Response.json({items:[],waiting_for_me:0})
    return Response.json({}, {status:503})
  }))
  const view=render(<Boundary><App/></Boundary>)
  await act(async()=>{await vi.advanceTimersByTimeAsync(0)})
  return view
}
for(const lang of ['tr','en']){
  it.each([['object',{path:'inert'}],['array',['inert']],['number',42],['boolean',true]])(lang+' renders a process event with non-string name (%s) without crashing',async(_kind,value)=>{
    const view=await mount(lang,value)
    expect(screen.queryByText('Nested event render failed')).toBeNull()
    const tableRow=view.container.querySelector('.table-wrap tbody tr') as HTMLElement|null
    expect(tableRow).not.toBeNull()
    expect(tableRow!.textContent).toContain('nested-fixture-device')
    expect(tableRow!.textContent).not.toContain('[object Object]')
    fireEvent.click(tableRow!)
    expect(screen.queryByText('Nested event render failed')).toBeNull()
    expect(view.container.querySelector('.event-detail')).not.toBeNull()
  })
  it(lang+' preserves valid process basename and raw technical evidence',async()=>{
    const view=await mount(lang,'C:/lab/synthetic-worker.exe')
    expect(screen.queryByText('Nested event render failed')).toBeNull()
    const tableRow=view.container.querySelector('.table-wrap tbody tr') as HTMLElement|null
    expect(tableRow).not.toBeNull()
    expect(tableRow!.textContent).toContain('synthetic-worker.exe')
    fireEvent.click(tableRow!)
    const detail=view.container.querySelector('.event-detail') as HTMLElement|null
    expect(detail).not.toBeNull()
    expect(within(detail!).getByText('synthetic-worker.exe')).toBeTruthy()
    expect(detail!.querySelector('pre')?.textContent).toContain('C:/lab/synthetic-worker.exe')
  })
  it(lang+' network detail tolerates a non-string optional process field',async()=>{
    const view=await mount(lang,{path:'inert'},'net.conn')
    expect(screen.queryByText('Nested event render failed')).toBeNull()
    const tableRow=view.container.querySelector('.table-wrap tbody tr') as HTMLElement|null
    expect(tableRow).not.toBeNull()
    fireEvent.click(tableRow!)
    expect(screen.queryByText('Nested event render failed')).toBeNull()
    expect(view.container.querySelector('.event-detail')).not.toBeNull()
  })
}
