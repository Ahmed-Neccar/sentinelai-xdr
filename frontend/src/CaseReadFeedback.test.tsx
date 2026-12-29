import {act, cleanup, fireEvent, render, screen, within} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'
import fixture from './features/cases/priorityRouterFixture.json'

const id='00000000-0000-0000-0000-0000000000ce'
const title='Synthetic read-only case'
const retainedNote='Synthetic previously confirmed note'
const detail={...fixture.get,id,title}
const populated={...detail,comments:[{id:'note-fixture',body:retainedNote,created_at:detail.created_at}]}
const listRow={id,title,status:detail.status,severity:detail.severity,priority:detail.priority,updated_at:detail.updated_at,assigned_to:null}
const auditor={id:'synthetic-reader',organization_id:'synthetic-org',full_name:'Offline reader',email:'reader@example.invalid',roles:['auditor'],is_active:true}
const labels={
 en:{loading:'Loading case evidence…',error:'Could not load case details.',stale:'Could not refresh case details. Last available case details are shown.',refresh:'Refresh',progress:'Refresh response progress',refreshing:'Refreshing case details. Last available case details are shown.',loaded:'Case details loaded.',empty:'No linked findings. This case may have been created manually.',notes:'No analyst notes yet.',history:'No status changes recorded.',evidence:'Insufficient evidence for an event summary.'},
 tr:{loading:'Vaka kanıtı yükleniyor…',error:'Vaka bilgileri alınamadı.',stale:'Vaka bilgileri yenilenemedi. Son alınan vaka bilgileri gösteriliyor.',refresh:'Yenile',progress:'Müdahale durumunu yenile',refreshing:'Vaka bilgileri yenileniyor. Son alınan vaka bilgileri gösteriliyor.',loaded:'Vaka bilgileri yüklendi.',empty:'Bağlı bulgu yok. Bu vaka elle oluşturulmuş olabilir.',notes:'Henüz analist notu yok.',history:'Kayıtlı durum değişikliği yok.',evidence:'Olay özeti için yeterli kanıt yok.'},
}
const json=(value:unknown,status=200)=>Response.json(value,{status})
const fail=(status:number)=>json({error:{code:'synthetic_error',message:'Synthetic read error'}},status)
function hold(){
 let finish!:(value:Response)=>void
 const result=new Promise<Response>(resolve=>{finish=resolve})
 return {result,respond:async(response:Response)=>{await act(async()=>finish(response))}}
}

afterEach(()=>{cleanup();vi.unstubAllGlobals();localStorage.clear();history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')})

async function open(language:keyof typeof labels,...responses:Promise<Response>[]){
 localStorage.setItem('sentinel-language',language)
 history.replaceState(null,'','#/cases')
 const reads:string[]=[],unexpected:string[]=[]
 const fetchMock=vi.fn(async(input:RequestInfo|URL,init?:RequestInit)=>{
   const url=new URL(String(input),'https://synthetic.invalid')
   const method=init?.method??'GET',path=url.pathname
   // App bootstraps its fake session locally; case data is strictly GET-only.
   if(url.origin==='https://synthetic.invalid'&&path==='/api/v1/auth/refresh'&&method==='POST')return json({access_token:'synthetic-session',user:auditor})
   if(url.origin==='https://synthetic.invalid'&&method==='GET'){
     if(path==='/api/v1/cases')return json({items:[listRow],page:1,page_size:100,total:1})
     if(path==='/api/v1/cases/pending-approvals')return json({items:[],waiting_for_me:0})
     if(path==='/api/v1/detections')return json({items:[],page:1,page_size:30,total:0})
     if(path==='/api/v1/cases/'+id){reads.push(method+' '+path);const next=responses.shift();if(next)return next}
   }
   unexpected.push(method+' '+url.href)
   throw new Error('Unexpected synthetic fixture request')
 })
 vi.stubGlobal('fetch',fetchMock)
 render(<App/>)
 fireEvent.click(await screen.findByRole('button',{name:title}))
 const q=within(await screen.findByRole('dialog',{name:title}))
 const t=labels[language]
 const state=(message:string)=>q.queryAllByRole('status').find(n=>n.textContent===message)
 const click=async(name:string)=>{await act(async()=>fireEvent.click(q.getByRole('button',{name})))}
 const empty=()=>{expect(q.getByText(t.empty)).toBeTruthy();expect(q.getByText(t.notes)).toBeTruthy();expect(q.getByText(t.history)).toBeTruthy();expect(state(t.evidence)).toBeTruthy()}
 const assertReads=(count:number)=>{expect(reads).toEqual(Array(count).fill('GET /api/v1/cases/'+id));expect(unexpected).toEqual([])}
 return {q,t,state,click,empty,assertReads}
}

for(const language of ['en','tr'] as const){
 for(const code of [403,404,503]){
  it(language+' initial held GET then '+code+' is error, not empty; GET retry recovers',async()=>{
   const first=hold(),retry=hold()
   const x=await open(language,first.result,retry.result)
   expect(x.state(x.t.loading)).toBeTruthy()
   expect(x.q.queryByText(x.t.empty)).toBeNull()
   expect(x.q.queryByRole('alert')).toBeNull()
   await first.respond(fail(code))
   expect(x.q.getByRole('alert').textContent).toContain(x.t.error)
   expect(x.state(x.t.loading)).toBeUndefined()
   expect(x.q.queryByText(x.t.empty)).toBeNull()
   expect(x.q.queryByText(x.t.notes)).toBeNull()
   await x.click(x.t.refresh)
   expect(x.state(x.t.loading)).toBeTruthy()
   expect(x.q.queryByRole('alert')).toBeNull()
   await retry.respond(json(detail))
   x.empty()
   expect(x.q.queryByRole('alert')).toBeNull()
   expect(x.state(x.t.loading)).toBeUndefined()
   x.assertReads(2)
  })
 }
 it(language+' valid empty related data is distinct from failure or pending',async()=>{
   const first=hold(),x=await open(language,first.result)
   expect(x.state(x.t.loading)).toBeTruthy()
   expect(x.q.queryByText(x.t.empty)).toBeNull()
   await first.respond(json(detail));x.empty()
   expect(x.q.queryByRole('alert')).toBeNull()
   expect(x.state(x.t.loading)).toBeUndefined()
   x.assertReads(1)
 })
 it(language+' held refresh announces pending retained details, then clears them on valid empty response',async()=>{
   const first=hold(),refresh=hold(),x=await open(language,first.result,refresh.result)
   const live=x.state(x.t.loading)
   expect(live).toBeTruthy()
   await first.respond(json(populated))
   expect(x.q.getByText(retainedNote)).toBeTruthy()
   await x.click(x.t.progress)
   // The same live-region element must communicate the transition during refresh,
   // not announce an empty or up-to-date result while the promise is held.
   expect(x.state(x.t.refreshing)).toBe(live)
   expect(live?.getAttribute('aria-live')).toBe('polite')
   expect(live?.getAttribute('aria-atomic')).toBe('true')
   expect(x.q.getByText(retainedNote)).toBeTruthy()
   expect(x.q.queryByText(x.t.notes)).toBeNull()
   await refresh.respond(json(detail))
   expect(x.state(x.t.loaded)).toBe(live)
   expect(x.q.queryByText(retainedNote)).toBeNull()
   x.empty();expect(x.q.queryByRole('alert')).toBeNull();x.assertReads(2)
 })
 it(language+' 503 refresh failure retains stale details and warning throughout pending GET retry',async()=>{
   const first=hold(),failed=hold(),retry=hold(),x=await open(language,first.result,failed.result,retry.result)
   await first.respond(json(populated))
   await x.click(x.t.progress);await failed.respond(fail(503))
   expect(x.q.getByRole('alert').textContent).toContain(x.t.stale)
   expect(x.q.getByText(retainedNote)).toBeTruthy()
   expect(x.q.queryByText(x.t.notes)).toBeNull()
   await x.click(x.t.refresh)
   // A retry is not a successful refresh. Do not remove the stale warning early.
   expect(x.q.queryByRole('alert')?.textContent??'').toContain(x.t.stale)
   expect(x.state(x.t.refreshing)).toBeTruthy()
   expect(x.q.getByText(retainedNote)).toBeTruthy()
   expect(x.state(x.t.loaded)).toBeUndefined()
   await retry.respond(json(detail))
   expect(x.q.queryByRole('alert')).toBeNull()
   expect(x.q.queryByText(retainedNote)).toBeNull()
   expect(x.state(x.t.loaded)).toBeTruthy()
   x.empty();x.assertReads(3)
 })
 it(language+' an older failed GET cannot finish a newer pending read or show a false alert',async()=>{
   const first=hold(),older=hold(),latest=hold(),x=await open(language,first.result,older.result,latest.result)
   await first.respond(json(populated))
   await x.click(x.t.progress);await x.click(x.t.progress)
   await older.respond(fail(503))
   expect(x.state(x.t.refreshing)).toBeTruthy()
   expect(x.q.queryByRole('alert')).toBeNull()
   expect(x.q.getByText(retainedNote)).toBeTruthy()
   await latest.respond(json(detail))
   expect(x.state(x.t.loaded)).toBeTruthy()
   expect(x.q.queryByRole('alert')).toBeNull()
   expect(x.q.queryByText(retainedNote)).toBeNull()
   x.empty();x.assertReads(3)
 })
}
