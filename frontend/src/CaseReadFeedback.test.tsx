import {act, cleanup, fireEvent, render, screen, within} from '@testing-library/react'
import {useState} from 'react'
import {renderToStaticMarkup} from 'react-dom/server'
import {afterEach, expect, it, vi} from 'vitest'
import App, {CaseDetail} from './App'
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

// Render the real drawer with its opener. Static App render selects the locale
// without mounting any session effects, so even the mock transport is GET-only.
async function readDrawer(language:keyof typeof labels,stale:boolean,status:number|'unknown',retry?:Promise<Response>){
 const path='/api/v1/cases/'+id
 const replies:(Promise<Response>|Error)[]=[]
 if(stale)replies.push(Promise.resolve(json(populated)))
 replies.push(status==='unknown'?new Error('Synthetic read error'):Promise.resolve(fail(status)))
 if(retry)replies.push(retry)
 const fetchMock=vi.fn(async(input:RequestInfo|URL,init?:RequestInit)=>{
  const reply=replies.shift()
  if(String(input)!==path||(init?.method??'GET')!=='GET'||init?.body!=null||!reply)throw Error('Unexpected request')
  if(reply instanceof Error)throw reply
  return reply
 })
 vi.stubGlobal('fetch',fetchMock)
 localStorage.setItem('sentinel-language',language)
 renderToStaticMarkup(<App/>)
 const closed=vi.fn(),setError=vi.fn()
 function List(){
  const [selected,select]=useState(false)
  return <>
   <button type="button" onClick={()=>select(true)}>{title}</button>
   {selected&&<CaseDetail caseRow={listRow} canMutate={false} isAdmin={false} actorId={auditor.id}
    assignees={[]} setError={setError} close={()=>{closed();select(false)}}/>}
  </>
 }
 render(<List/>)
 const opener=screen.getByRole('button',{name:title})
 opener.focus()
 await act(async()=>{fireEvent.click(opener)})
 const q=within(screen.getByRole('dialog',{name:title}))
 const tr=language==='tr',t=labels[language]
 const close=q.getByRole('button',{name:tr?'Kapat':'Close'})
 if(stale)await act(async()=>{fireEvent.click(q.getByRole('button',{name:t.progress}))})
 const back=tr?'Vakalar listesine dön':'Return to cases'
 const hint=tr?'Erişim veya hizmetle ilgili bir sorun olabilir. Sorun sürerse yöneticinize danışın.'
  :'There may be an access or service issue. If it persists, contact your administrator.'
 function assertClosed(count:number){
  expect(closed).toHaveBeenCalledTimes(1)
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(document.activeElement).toBe(opener)
  expect(setError).not.toHaveBeenCalled()
  expect(fetchMock.mock.calls.map(([url,init])=>[url,init?.method??'GET',init?.body])).toEqual(
   Array(count).fill([path,'GET',undefined]))
 }
 return {q,t,close,back,hint,assertClosed}
}

for(const language of ['en','tr'] as const){
 for(const status of [403,404,503,'unknown'] as const){
  it.each([false,true])(language+' GET-only return after '+status+' (retained data: %s)',async stale=>{
   const {q,t,close,back,hint,assertClosed}=await readDrawer(language,stale,status)
   const alert=q.getByRole('alert')
   expect(alert.textContent).toContain(stale?t.stale:t.error)
   expect(alert.textContent).not.toMatch(/403|404|503|Synthetic read error|synthetic_error|denied|not found|reddedildi|bulunamadı/i)
   expect(q.queryByText(t.notes)).toBeNull()
   if(stale)expect(q.getByText(retainedNote)).toBeTruthy()
   expect.soft(alert.textContent).toContain(hint)
   const button=q.getByRole('button',{name:back})
   expect(button.getAttribute('type')).toBe('button')
   if(!stale){
    fireEvent.keyDown(close,{key:'Tab',shiftKey:true})
    expect(document.activeElement).toBe(button)
    fireEvent.keyDown(button,{key:'Tab'})
    expect(document.activeElement).toBe(close)
   }
   button.focus()
   fireEvent.click(button)
   assertClosed(stale?2:1)
  })
 }

 it.each([false,true])(language+' GET-only retry keeps focus and recovers (retained data: %s)',async stale=>{
  const retry=hold()
  const {q,t,close,back,assertClosed}=await readDrawer(language,stale,503,retry.result)
  const refresh=q.getByRole('button',{name:t.refresh})
  refresh.focus()
  fireEvent.click(refresh)
  expect(document.activeElement).toBe(close)
  expect(q.getByText(stale?t.refreshing:t.loading)).toBeTruthy()
  if(stale){
   expect(q.getByRole('alert').textContent).toContain(t.stale)
   expect(q.getByText(retainedNote)).toBeTruthy()
  }else expect(q.queryByRole('alert')).toBeNull()
  await retry.respond(json(detail))
  expect(q.getByText(t.loaded)).toBeTruthy()
  expect(q.queryByRole('alert')).toBeNull()
  expect(q.queryByRole('button',{name:back})).toBeNull()
  expect(document.activeElement).toBe(close)
  fireEvent.keyDown(close,{key:'Escape'})
  assertClosed(stale?3:2)
 })

 it(language+' GET-only return during a stale retry ignores a late error and keeps focus on the opener',async()=>{
  const retry=hold()
  const {q,t,back,assertClosed}=await readDrawer(language,true,503,retry.result)
  fireEvent.click(q.getByRole('button',{name:t.refresh}))
  expect(q.getByText(t.refreshing)).toBeTruthy()
  const button=q.getByRole('button',{name:back})
  button.focus()
  fireEvent.click(button)
  assertClosed(3)
  await retry.respond(fail(404))
  assertClosed(3)
 })
}

for(const language of ['en','tr'] as const){
 it.each([
  ['missing',undefined],['null',null],['object',{}],['string','invalid'],
 ] as const)(language+' distinguishes %s analyst notes from a confirmed empty list',async(_,comments)=>{
   const first=hold(),recovery=hold(),x=await open(language,first.result,recovery.result)
   const {comments:old,...base}=detail
   await first.respond(json(comments===undefined?base:{...base,comments}))
   const unavailable=language==='tr'?'Analist notları alınamadı.':'Analyst notes are unavailable.'
   expect(x.q.getByText(unavailable)).toBeTruthy()
   expect(x.q.queryByText(x.t.notes)).toBeNull()
   await x.click(x.t.progress)
   await recovery.respond(json(detail))
   expect(x.q.queryByText(unavailable)).toBeNull()
   expect(x.q.getByText(x.t.notes)).toBeTruthy()
   x.assertReads(2)
 })
}

for(const language of ['en','tr'] as const){
 for(const field of ['history','detections'] as const){
  it.each([['missing',undefined],['null',null],['object',{}],['string','invalid'],['null row',[null]]] as const)(language+' distinguishes %s '+field+' from a confirmed empty list',async(_,value)=>{
   const first=hold(),recovery=hold(),x=await open(language,first.result,recovery.result)
   const {[field]:old,...base}=detail
   await first.respond(json(value===undefined?base:{...base,[field]:value}))
   const unavailable=field==='history'
    ?(language==='tr'?'Durum geçmişi alınamadı.':'Status history is unavailable.')
    :(language==='tr'?'Bağlı bulgular alınamadı.':'Linked findings are unavailable.')
   expect(x.q.getByText(unavailable)).toBeTruthy()
   if(field==='history'){
    expect(x.q.queryByText(x.t.history)).toBeNull()
    expect(x.q.getByText(x.t.empty)).toBeTruthy()
   }else{
    expect(x.q.queryByText(x.t.empty)).toBeNull()
    expect(x.state(x.t.evidence)).toBeUndefined()
    expect(x.q.getByText(x.t.history)).toBeTruthy()
   }
   await x.click(x.t.progress)
   await recovery.respond(json(detail))
   expect(x.q.queryByText(unavailable)).toBeNull()
   x.empty()
   x.assertReads(2)
  })
 }
}

for(const language of ['en','tr'] as const){
 it.each([
  ['history', [{id:'h1',from_status:42,to_status:'open'}]],
  ['detections',[{id:'f1',title:'Synthetic',severity:'high',events:[{}]}]],
  ['history',[{id:'h1',from_status:{},to_status:'open'}]],
  ['detections',[{id:'f1',title:'Synthetic',severity:'high',events:[{id:42}]}]],
  ['detections',[{id:'f1',title:'Synthetic',severity:'high',events:[{id:'e1',event_type:{}}]}]],
  ['detections',[{id:'f1',title:'Synthetic',severity:'high',events:[{id:'e1',host_id:{}}]}]]
 ] as const)(language+' rejects malformed nested %s without false evidence',async(field,value)=>{
  const first=hold(),x=await open(language,first.result)
  await first.respond(json({...detail,[field]:value}))
  const msg=field==='history'?(language==='tr'?'Durum geçmişi alınamadı.':'Status history is unavailable.'):(language==='tr'?'Bağlı bulgular alınamadı.':'Linked findings are unavailable.')
  expect(x.q.getByText(msg)).toBeTruthy()
  x.assertReads(1)
 })
}

for (const language of ['en', 'tr'] as const) {
  it.each([
    ['null note', [null]],
    ['non-text note', [{id:'note', body:{}}]],
    ['repeated note', [populated.comments[0], populated.comments[0]]],
  ])('%s does not break the case or imply zero notes (' + language + ')', async (_, comments) => {
    const first = hold(), recovery = hold()
    const x = await open(language, first.result, recovery.result)
    await first.respond(json({...detail, comments}))
    const message = language === 'tr' ? 'Analist notları alınamadı.' : 'Analyst notes are unavailable.'
    expect(x.q.getByText(message)).toBeTruthy()
    expect(x.q.queryByText(x.t.notes)).toBeNull()
    expect(x.q.getByText(x.t.history)).toBeTruthy()
    await x.click(x.t.progress)
    await recovery.respond(json(populated))
    expect(x.q.getByText(retainedNote)).toBeTruthy()
    expect(x.q.queryByText(message)).toBeNull()
    x.assertReads(2)
  })

  it(language + ' distinguishes incomplete event lists from zero events', async () => {
    const first = hold(), recovery = hold()
    const x = await open(language, first.result, recovery.result)
    const finding = {id:'f1', title:'Synthetic finding', severity:'low'}
    await first.respond(json({...detail, detections:[finding]}))
    const warning = language === 'tr' ? 'Bağlı olay listesi eksik.' : 'Linked event list incomplete.'
    expect(x.q.getByText(warning)).toBeTruthy()
    expect(x.q.getByText(finding.title)).toBeTruthy()
    expect(x.q.queryByText(/(Unique events|Benzersiz olaylar) · 0/)).toBeNull()
    await x.click(x.t.progress)
    await recovery.respond(json({...detail, detections:[{...finding, events:[]}]}))
    expect(x.q.queryByText(warning)).toBeNull()
    expect(x.q.getByText(/(Unique events|Benzersiz olaylar) · 0/)).toBeTruthy()
    x.assertReads(2)
  })
}

for (const language of ['en', 'tr'] as const) {
  it.each([
    ['title', {title:{}}],
    ['missing title', {title:undefined}],
    ['missing severity', {severity:undefined}],
    ['severity', {severity:null}],
    ['status', {status:[]}],
  ] as const)(language + ' retains the last case after a malformed %s and recovers', async (_, patch) => {
    const first = hold(), broken = hold(), retry = hold()
    const x = await open(language, first.result, broken.result, retry.result)
    await first.respond(json(populated))
    await x.click(x.t.progress)
    await broken.respond(json({...detail, ...patch}))
    expect(x.q.getByRole('alert').textContent).toContain(x.t.stale)
    expect(x.q.getByText(retainedNote)).toBeTruthy()
    expect(x.q.queryByText(x.t.notes)).toBeNull()
    await x.click(x.t.refresh)
    await retry.respond(json(detail))
    expect(x.q.queryByRole('alert')).toBeNull()
    expect(x.q.queryByText(retainedNote)).toBeNull()
    x.empty()
    x.assertReads(3)
  })
}
