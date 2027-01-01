import {act,cleanup,fireEvent,render,screen,within} from '@testing-library/react'
import {afterEach,expect,it,vi} from 'vitest'
import App from './App'
import {setAccessToken,setHttpLanguage} from './services/http'

const {writes,settled}=vi.hoisted(()=>({writes:vi.fn(),settled:vi.fn()}))

// React silently drops setters after unmount. Observe dispatches and still use real state.
vi.mock('react',async original=>{
 const react=await original<typeof import('react')>()
 return {...react,useState(initial:unknown){
  const [value,set]=react.useState(initial)
  const dispatch=react.useCallback((next:unknown)=>{writes(next);set(next)},[set])
  return [value,dispatch]
 }}
})

// Restore only an in-memory auditor. Host reads use the real response/error adapter.
vi.mock('./services/http',async original=>{
 const http=await original<typeof import('./services/http')>()
 return {...http,api:(path:string,init?:RequestInit)=>{
  if(path==='/auth/refresh')return Promise.resolve({access_token:'fixture',user:{id:'reader',
   organization_id:'offline',full_name:'Fixture',email:'reader@example.invalid',roles:['auditor'],is_active:true}})
  const result=http.api(path,init)
  return path.startsWith('/hosts/')?result.finally(()=>settled(path)):result
 }}
})

afterEach(()=>{
 cleanup();vi.useRealTimers();vi.unstubAllGlobals();vi.clearAllMocks()
 localStorage.clear();history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')
})

const one='fixture-one',two='fixture-two'
const time='2026-12-28T10:00:00Z'
const hosts=[one,two].map(host_id=>({host_id,event_count:701,first_seen:time,last_seen:time,event_types:{}}))
type Outcome='A'|'B'|503

async function open(language:'tr'|'en'){
 const tr=language==='tr'
 const error=tr?'İstek başarısız (503)':'Request failed (503)'
 const total=tr?'Toplam olay':'Total events'
 const details:{host:string,resolve:(response:Response)=>void}[]=[]
 const unexpected:string[]=[]
 let lists=0
 vi.useFakeTimers({toFake:['setInterval','clearInterval','setTimeout','clearTimeout']})
 localStorage.setItem('sentinel-language',language)
 history.replaceState(null,'','#/hosts')
 vi.stubGlobal('fetch',vi.fn(async(url:string,init?:RequestInit)=>{
  if((init?.method??'GET')==='GET'&&init?.body==null){
   if(url==='/api/v1/hosts'){lists++;return Response.json(hosts)}
   for(const host of [one,two])if(url==='/api/v1/hosts/'+host)
    return new Promise<Response>(resolve=>details.push({host,resolve}))
   if(url==='/api/v1/detections?page_size=30')return Response.json({items:[],total:0})
   if(url==='/api/v1/cases/pending-approvals')return Response.json({items:[],waiting_for_me:0})
  }
  unexpected.push((init?.method??'GET')+' '+url)
  throw Error('Unexpected fixture request')
 }))
 await act(async()=>{render(<App/>)})
 const select=(host:string)=>fireEvent.click(within(screen.getByRole('table')).getByText(host))
 const panel=()=>within(document.querySelector<HTMLElement>('.host-detail')!)
 const check=(count:number,...ids:string[])=>{
  expect(unexpected).toEqual([])
  expect(lists).toBe(count)
  expect(details.map(d=>d.host)).toEqual(ids)
 }
 const tick=async(ms=5000)=>{await act(async()=>{await vi.advanceTimersByTimeAsync(ms)})}
 const reply=async(index:number,outcome:Outcome)=>{
  const {host,resolve}=details[index]
  const response=outcome===503?Response.json({},{status:503}):Response.json({
   host_id:host,first_seen:time,last_seen:time,event_count:outcome==='A'?17:29,
   event_types:{'process.start':1},detections:[],recent_events:[{
    id:'event-'+outcome,event_type:'process.start',event_time:time,
    attributes:{process_name:'marker-'+outcome,parent_process_name:'fixture-parent'},
   }],
  })
  writes.mockClear();settled.mockClear()
  await act(async()=>{resolve(response)})
  expect(settled.mock.calls).toEqual([['/hosts/'+host]])
 }
 const failed=()=>{
  expect(panel().getByText(error)).toBeTruthy()
  expect(panel().queryByText(total)).toBeNull()
  expect(panel().queryByText(/marker-/)).toBeNull()
 }
 const visible=(marker:'A'|'B',host=one)=>{
  const q=panel()
  expect(q.getByRole('heading',{name:host})).toBeTruthy()
  expect(q.queryByText(error)).toBeNull()
  expect(q.getByText(total).parentElement?.querySelector('b')?.textContent).toBe(marker==='A'?'17':'29')
  expect(q.getByText('marker-'+marker+' ← fixture-parent')).toBeTruthy()
  expect(q.getAllByText(/marker-/)).toHaveLength(1)
 }
 select(one);check(1,one)
 expect(panel().getByText(tr?'Cihaz etkinliği yükleniyor…':'Loading host activity…')).toBeTruthy()
 const close=()=>fireEvent.click(panel().getByRole('button',{name:tr?'Kapat':'Close'}))
 return {check,tick,reply,failed,visible,close,select,error}
}

for(const language of ['tr','en'] as const){
 it(language+' clears the initial 503 only after the 5s detail poll succeeds',async()=>{
  const x=await open(language)
  await x.reply(0,503);x.failed()
  expect(writes).toHaveBeenCalledWith(x.error)
  await x.tick(4999);x.check(1,one)
  await x.tick(1);x.check(2,one,one);x.failed()
  await x.reply(1,'A');x.visible('A')
 })
 it(language+' replaces 17/A through a 503 with 29/B in the same panel',async()=>{
  const x=await open(language)
  await x.reply(0,'A');x.visible('A')
  await x.tick();await x.reply(1,503);x.failed()
  await x.tick();x.check(3,one,one,one);x.failed()
  await x.reply(2,'B');x.visible('B')
 })
 for(const late of ['A',503] as const){
  it(language+' ignores late '+late+' after a newer 29/B',async()=>{
   const x=await open(language)
   await x.tick();x.check(2,one,one)
   await x.reply(1,'B');x.visible('B')
   await x.reply(0,late);x.visible('B')
   expect(writes).not.toHaveBeenCalled()
  })
  it(language+' stops detail polls and dispatches after close with late '+late,async()=>{
   const x=await open(language)
   x.close();await x.tick(10000);x.check(3,one)
   expect(document.querySelector('.host-detail')).toBeNull()
   x.select(two);x.check(3,one,two)
   await x.reply(1,'B');x.visible('B',two)
   expect(writes).toHaveBeenCalledWith(expect.objectContaining({host_id:two,event_count:29}))
   await x.reply(0,late);x.visible('B',two)
   expect(writes).not.toHaveBeenCalled()
   await x.tick();x.check(4,one,two,two)
   await x.reply(2,'B');x.visible('B',two)
  })
 }
 it(language+' keeps a newer failure until a subsequent successful response',async()=>{
  const x=await open(language)
  await x.tick();await x.reply(1,503);x.failed()
  await x.reply(0,'A');x.failed();expect(writes).not.toHaveBeenCalled()
  await x.tick();await x.reply(2,'B');x.visible('B')
 })
 it(language+' accepts a slow success while a newer read is still pending',async()=>{
  const x=await open(language)
  await x.tick();x.check(2,one,one)
  await x.reply(0,'A');x.visible('A')
  await x.reply(1,'B');x.visible('B')
 })
}
