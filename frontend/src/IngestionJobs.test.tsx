import {act, cleanup, fireEvent, render, screen, within} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'

const labels={
 en:{title:'Recent jobs',refresh:'Refresh',empty:'No ingestion jobs yet.',loading:'Loading ingestion jobs…',failed:'Could not load ingestion jobs. Use Refresh to try again.',stale:'Could not refresh ingestion jobs. The last successful result is shown.',limit:'Showing the latest 30 of 31 jobs.'},
 tr:{title:'Son görevler',refresh:'Yenile',empty:'Henüz içe aktarma görevi yok.',loading:'İçe aktarma görevleri yükleniyor…',failed:'İçe aktarma görevleri alınamadı. Yenile düğmesiyle tekrar deneyin.',stale:'İçe aktarma görevleri yenilenemedi. Son başarılı sonuç gösteriliyor.',limit:'Toplam 31 görevden en yeni 30 görev gösteriliyor.'},
}
const user={id:'offline-analyst',organization_id:'synthetic',full_name:'Offline analyst',email:'analyst@example.invalid',roles:['analyst'],is_active:true}
const path='/api/v1/ingest/jobs?page_size=30'
const jobs=Array.from({length:31},(_,i)=>({
 id:'00000000-0000-0000-0000-'+String(i+1).padStart(12,'0'),original_filename:'offline-'+(i+1)+'.json',
 adapter:'generic_json',status:'completed',created_at:new Date(Date.UTC(2026,11,28,12,30-i)).toISOString(),
 stats:{accepted:i+1,quarantined:0},error:null,started_at:null,completed_at:null,data_source_id:null,
}))
const page=(items:typeof jobs)=>Response.json({items:items.slice(0,30),page:1,page_size:30,total:items.length})
const unavailable=()=>Response.json({error:{message:'Synthetic GET unavailable'}},{status:503})

afterEach(()=>{
 cleanup();vi.useRealTimers();vi.unstubAllGlobals();localStorage.clear()
 history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')
})

async function open(locale:keyof typeof labels){
 const t=labels[locale],requests:Array<(r:Response)=>void>=[],unexpected:string[]=[]
 vi.useFakeTimers({toFake:['setInterval','clearInterval','setTimeout','clearTimeout']})
 localStorage.setItem('sentinel-language',locale)
 history.replaceState(null,'','#/ingestion')
 vi.stubGlobal('fetch',vi.fn(async(input:RequestInfo|URL,init?:RequestInit)=>{
  const url=String(input),method=init?.method??'GET'
  // Inert App session bootstrap. All job traffic must be GET, with no upload.
  if(url==='/api/v1/auth/refresh'&&method==='POST')return Response.json({access_token:'synthetic-session',user})
  if(method==='GET'){
   if(url===path)return new Promise<Response>(resolve=>requests.push(resolve))
   if(url==='/api/v1/cases/pending-approvals')return Response.json({items:[],waiting_for_me:0})
   if(url==='/api/v1/detections?page_size=30')return page([])
  }
  unexpected.push(method+' '+url)
  throw Error('Unexpected offline request')
 }))
 await act(async()=>{render(<App/>)})
 const q=within(screen.getByRole('heading',{name:t.title}).closest('section')!)
 expect(requests).toHaveLength(1)
 const respond=async(index:number,value:Response)=>{await act(async()=>requests[index](value))}
 const refresh=()=>fireEvent.click(q.getByRole('button',{name:t.refresh}))
 const check=(count:number)=>{expect(unexpected).toEqual([]);expect(requests).toHaveLength(count)}
 return {q,t,respond,refresh,check}
}

for(const locale of ['en','tr'] as const){
 it(locale+' first GET pending is not an empty history, even across a polling tick',async()=>{
  const {q,t,respond,check}=await open(locale)
  expect(q.queryByText(t.empty)).toBeNull()
  expect(q.getByRole('status').textContent).toContain(t.loading)
  act(()=>vi.advanceTimersByTime(5000))
  check(1)
  await respond(0,page([jobs[0]]))
  expect(q.getByText(jobs[0].original_filename)).toBeTruthy()
  expect(q.queryByText(t.loading)).toBeNull()
 })
 it(locale+' first 503 is an error and GET retry can confirm empty',async()=>{
  const {q,t,respond,refresh,check}=await open(locale)
  await respond(0,unavailable())
  expect(q.queryByText(t.empty)).toBeNull()
  expect(q.getByRole('alert').textContent).toContain(t.failed)
  expect(q.queryByText(t.loading)).toBeNull()
  refresh()
  expect(q.getByRole('status').textContent).toContain(t.loading)
  await respond(1,page([]))
  expect(q.getByText(t.empty)).toBeTruthy()
  expect(screen.queryByRole('alert')).toBeNull()
  check(2)
 })
 it(locale+' successful empty page has no jobs or errors',async()=>{
  const {q,t,respond,check}=await open(locale)
  await respond(0,page([]))
  expect(q.getByText(t.empty)).toBeTruthy()
  expect(q.queryByRole('table')).toBeNull()
  expect(q.queryByRole('alert')).toBeNull()
  check(1)
 })
 it(locale+' successful rows preserve the returned filenames and order',async()=>{
  const {q,t,respond,check}=await open(locale)
  await respond(0,page(jobs.slice(0,2)))
  expect(q.getAllByRole('row').slice(1).map(r=>within(r).getAllByRole('cell')[0].textContent)).toEqual(['offline-1.json','offline-2.json'])
  expect(q.queryByText(t.empty)).toBeNull()
  check(1)
 })
 it(locale+' distinguishes the latest 30 from the total of 31',async()=>{
  const {q,t,respond,check}=await open(locale)
  await respond(0,page(jobs))
  expect(q.getAllByRole('row')).toHaveLength(31) // header and 30 records
  expect(q.getByText('offline-30.json')).toBeTruthy()
  expect(q.queryByText('offline-31.json')).toBeNull()
  expect(q.getByText(t.limit)).toBeTruthy()
  check(1)
 })
 it(locale+' background 503 retains rows and warning through retry until success',async()=>{
  const {q,t,respond,refresh,check}=await open(locale)
  await respond(0,page([jobs[0]]))
  act(()=>vi.advanceTimersByTime(5000))
  await respond(1,unavailable())
  expect(q.getByText(jobs[0].original_filename)).toBeTruthy()
  expect(q.getByRole('alert').textContent).toContain(t.stale)
  refresh()
  expect(q.getByRole('alert').textContent).toContain(t.stale)
  expect(q.getByText(jobs[0].original_filename)).toBeTruthy()
  await respond(2,page([jobs[1]]))
  expect(q.getByText(jobs[1].original_filename)).toBeTruthy()
  expect(q.queryByText(jobs[0].original_filename)).toBeNull()
  expect(screen.queryByRole('alert')).toBeNull()
  check(3)
 })
 it(locale+' failed refresh of an empty page cannot assert current emptiness',async()=>{
  const {q,t,respond,refresh,check}=await open(locale)
  await respond(0,page([]))
  refresh()
  await respond(1,unavailable())
  expect(q.queryByText(t.empty)).toBeNull()
  expect(q.getByRole('alert').textContent).toContain(t.stale)
  expect(q.getByRole('alert').textContent).toContain(locale==='tr'?'Önceki listede görev yoktu.':'The previous list was empty.')
  check(2)
 })
 it(locale+' a delayed older poll cannot replace a newer successful refresh',async()=>{
  const {q,respond,refresh,check}=await open(locale)
  await respond(0,page([jobs[0]]))
  act(()=>vi.advanceTimersByTime(5000))
  refresh()
  await respond(2,page([jobs[1]]))
  await respond(1,page([]))
  expect(q.getByText(jobs[1].original_filename)).toBeTruthy()
  expect(q.queryByRole('alert')).toBeNull()
  check(3)
 })
 it(locale+' inconsistent empty page with a nonzero total cannot confirm zero',async()=>{
  const {q,t,respond,check}=await open(locale)
  await respond(0,Response.json({items:[],page:1,page_size:30,total:1}))
  expect(q.queryByText(t.empty)).toBeNull()
  expect(q.getByRole('alert').textContent).toContain(t.failed)
  check(1)
 })
}

// Hold the fetch promise itself. Advancing the clock never rejects or times out the mock.
const advance=async(ms:number)=>{await act(async()=>{await vi.advanceTimersByTimeAsync(ms)})}
for(const locale of ['en','tr'] as const){
 const delayed=locale==='tr'
  ?'Yenileme gecikti. Liste güncel olmayabilir. Yenile düğmesiyle tekrar deneyin.'
  :'Refresh is delayed. The list may be out of date. Use Refresh to try again.'
 for(const populated of [false,true]){
  it(locale+' held silent GET warns on '+(populated?'filled':'empty')+' history until manual recovery and ignores late data',async()=>{
   const {q,t,respond,refresh,check}=await open(locale)
   await respond(0,page(populated?[jobs[0]]:[]))
   const previous=populated?jobs[0].original_filename:t.empty
   expect(q.getByText(previous)).toBeTruthy()
   await advance(5000) // the background GET starts, request 1 is left unresolved
   check(2)
   await advance(9999)
   expect(q.queryByRole('alert')).toBeNull()
   expect(q.getByText(previous)).toBeTruthy()
   await advance(1)
   expect.soft(q.queryByRole('alert')?.textContent??'','15s after confirmation').toContain(delayed)
   expect.soft(q.queryByText(t.empty)).toBeNull()
   if(populated)expect(q.getByText(previous)).toBeTruthy()
   else expect.soft(q.queryByRole('alert')?.textContent??'').toContain(locale==='tr'?'Önceki listede görev yoktu.':'The previous list was empty.')
   await advance(45000)
   check(2)
   expect.soft(q.queryByRole('alert')?.textContent??'','60s after confirmation').toContain(delayed)
   expect.soft(q.queryByText(t.empty)).toBeNull()
   if(populated)expect(q.getByText(previous)).toBeTruthy()
   refresh()
   check(3)
   expect.soft(q.queryByRole('alert')?.textContent??'','manual retry pending').toContain(delayed)
   expect(q.getByRole('status').textContent).toContain(locale==='tr'?'İçe aktarma görevleri yenileniyor…':'Refreshing ingestion jobs…')
   await respond(2,page([jobs[1]]))
   expect(q.queryByRole('alert')).toBeNull()
   expect(q.getByText(jobs[1].original_filename)).toBeTruthy()
   await respond(1,page([jobs[2]]))
   expect(q.getByText(jobs[1].original_filename)).toBeTruthy()
   expect(q.queryByText(jobs[2].original_filename)).toBeNull()
   expect(q.queryByRole('alert')).toBeNull()
   check(3)
  })
 }
 it(locale+' a successful poll resets freshness and a slow current poll may recover without retry',async()=>{
  const {q,t,respond,check}=await open(locale)
  await respond(0,page([jobs[0]]))
  await advance(9000)
  await respond(1,page([jobs[1]]))
  await advance(14999)
  check(3)
  expect(q.queryByRole('alert')).toBeNull()
  await advance(1)
  expect(q.getByRole('alert').textContent).toContain(delayed)
  await respond(2,page([]))
  expect(q.getByText(t.empty)).toBeTruthy()
  expect(q.queryByRole('alert')).toBeNull()
  check(3)
 })
}

// Synthetic HTTP 200 pages with a valid prefix and one malformed row.
const incoming={...jobs[30],original_filename:'new-queued.json',status:'queued',stats:{}}
const jobPage=(...items:unknown[])=>Response.json({items,page:1,page_size:30,total:items.length})
for(const locale of ['en','tr'] as const){
 const tr=locale==='tr'
 const accepted=tr?'Kabul edilen: Bilinmiyor':'Accepted: Unknown'
 const quarantined=tr?'Karantinaya alınan: Bilinmiyor':'Quarantined: Unknown'
 const result=(a:number,q:number)=>tr?`${a} kabul edildi · ${q} karantinada`:`${a} accepted · ${q} quarantined`
 const states=['queued','completed','failed']
 it.each([
  {kind:'two explicit zeros',stats:{accepted:0,quarantined:0},expected:result(0,0)},
  {kind:'two positive counts',stats:{accepted:17,quarantined:3},expected:result(17,3)},
  {kind:'both missing',stats:{},expected:accepted+' · '+quarantined},
  {kind:'missing accepted beside zero',stats:{quarantined:0},expected:accepted+(tr?' · 0 karantinada':' · 0 quarantined')},
  {kind:'missing quarantined beside zero',stats:{accepted:0},expected:(tr?'0 kabul edildi · ':'0 accepted · ')+quarantined},
  {kind:'missing accepted beside positive',stats:{quarantined:3},expected:accepted+(tr?' · 3 karantinada':' · 3 quarantined')},
  {kind:'missing quarantined beside positive',stats:{accepted:17},expected:(tr?'17 kabul edildi · ':'17 accepted · ')+quarantined},
 ])(locale+' result counters show $kind for queued, completed and failed jobs',async({stats,expected})=>{
  const {q,respond,check}=await open(locale)
  await respond(0,jobPage(...states.map((status,i)=>({...jobs[i],status,stats}))))
  const rows=q.getAllByRole('row').slice(1).map(r=>within(r).getAllByRole('cell'))
  expect(rows.map(c=>c[2].textContent)).toEqual(tr?['Kuyrukta','tamamlandı','başarısız']:states)
  expect(rows.map(c=>c[3].textContent)).toEqual([expected,expected,expected])
  expect(q.queryByRole('alert')).toBeNull()
  check(1)
 })
 it(locale+' result counters reject invalid values, retain the previous page and recover',async()=>{
  const {q,t,respond,refresh,check}=await open(locale)
  await respond(0,page(jobs))
  let index=1
  for(const stats of [{accepted:-1},{accepted:0.5},{quarantined:-2},{quarantined:1.5}]){
   refresh()
   await respond(index++,jobPage({...incoming,stats}))
   expect(q.getByRole('alert').textContent).toContain(t.stale)
   expect(q.getByText(t.limit)).toBeTruthy()
   expect(q.getByText(result(1,0))).toBeTruthy()
   expect(q.queryByText(incoming.original_filename)).toBeNull()
  }
  refresh();await respond(index++,jobPage({...incoming,stats:{accepted:0}}))
  expect(q.queryByRole('alert')).toBeNull()
  expect(q.queryByText(t.limit)).toBeNull()
  expect(q.getByRole('cell',{name:(tr?'0 kabul edildi · ':'0 accepted · ')+quarantined})).toBeTruthy()
  refresh();await respond(index++,page([]))
  expect(q.getByText(t.empty)).toBeTruthy()
  expect(q.queryByRole('table')).toBeNull()
  check(index)
 })
}
const filenames=(q:Awaited<ReturnType<typeof open>>['q'])=>{
 const table=q.queryByRole('table')
 return table?[...table.querySelectorAll('tbody tr')].map(row=>row.firstElementChild?.textContent):[]
}

for(const locale of ['en','tr'] as const){
 for(const retained of [false,true]){
  it.each([
   {kind:'null row',bad:null},
   {kind:'missing filename',bad:{...jobs[1],original_filename:undefined}},
  ])(locale+(retained?' refresh':' initial')+' rejects a mixed page with $kind and recovers by GET',async({bad})=>{
   const {q,t,respond,refresh,check}=await open(locale)
   const expected=retained?jobs.slice(0,30).map(job=>job.original_filename):[]
   let index=0
   if(retained){
    await respond(index++,page(jobs))
    expect(filenames(q)).toEqual(expected)
    refresh()
   }
   await respond(index++,jobPage(incoming,bad))
   expect.soft(q.queryByRole('alert')?.textContent??'').toContain(retained?t.stale:t.failed)
   expect(q.queryByText(t.empty)).toBeNull()
   expect.soft(q.queryByText(incoming.original_filename)).toBeNull()
   expect(filenames(q)).toEqual(expected)
   expect(!!q.queryByText(t.limit)).toBe(retained)
   if(!retained)expect(q.queryByRole('table')).toBeNull()
   refresh()
   expect(filenames(q)).toEqual(expected)
   await respond(index++,jobPage(incoming,{...jobs[0],started_at:jobs[0].created_at}))
   expect(q.queryByRole('alert')).toBeNull()
   expect(q.queryByText(t.limit)).toBeNull()
   expect(filenames(q)).toEqual([incoming.original_filename,jobs[0].original_filename])
   check(index)
  })
 }
 it(locale+' rejects invalid display fields without replacing the last confirmed rows',async()=>{
  const {q,t,respond,refresh,check}=await open(locale)
  await respond(0,page([jobs[0]]))
  let index=1
  for(const patch of [
   {id:incoming.id},{id:' '},{id:'invalid'},{original_filename:{}},{adapter:[]},{status:' '},
   {created_at:'invalid'},{started_at:42},{stats:null},{stats:[]},
   {stats:{accepted:{}}},{stats:{quarantined:-1}},{stats:{accepted:1.5}},
  ]){
   refresh()
   await respond(index++,jobPage(incoming,{...jobs[1],...patch}))
   expect(q.queryByRole('alert')?.textContent??'',JSON.stringify(patch)).toContain(t.stale)
   expect(filenames(q)).toEqual([jobs[0].original_filename])
  }
  refresh()
  await respond(index++,page([]))
  expect(q.queryByRole('alert')).toBeNull()
  expect(q.getByText(t.empty)).toBeTruthy()
  check(index)
 })
}

const names=['Open','Open.json','örnek-01.json']
const namedJobs=names.map((original_filename,i)=>({...jobs[i],original_filename}))
for(const initial of ['en','tr'] as const){
 it(initial+' keeps original filenames across both language switches while translating job labels',async()=>{
  const {q,respond,check}=await open(initial)
  await respond(0,page(namedJobs))
  const sequence=[initial,initial==='tr'?'en':'tr',initial] as const
  for(const [i,locale] of sequence.entries()){
   const tr=locale==='tr'
   const selector=screen.getByRole('combobox',{name:tr?'Arayüz dili':'Interface language'})
   expect(q.getByRole('columnheader',{name:tr?'DOSYA':'FILE'})).toBeTruthy()
   expect(q.getByRole('button',{name:labels[locale].refresh})).toBeTruthy()
   // The adjacent raw status relies on App's real startAutoTranslate fallback.
   expect(q.getAllByRole('cell',{name:tr?'tamamlandı':'completed'})).toHaveLength(names.length)
   expect.soft(filenames(q),locale+' filenames').toEqual(names)
   check(1)
   const next=sequence[i+1]
   if(next)await act(async()=>{fireEvent.change(selector,{target:{value:next}})})
  }
 })
}

it('keeps Open literal when a later GET rewrites an existing filename in Turkish',async()=>{
 const {q,respond,refresh,check}=await open('tr')
 await respond(0,page([jobs[0]]))
 expect(filenames(q)).toEqual(['offline-1.json'])
 refresh()
 await respond(1,page([namedJobs[0]]))
 expect(q.getByRole('cell',{name:'tamamlandı'})).toBeTruthy()
 expect(filenames(q)).toEqual(['Open'])
 check(2)
})

for(const initial of ['en','tr'] as const){
 it(initial+' leads with the synthetic demo and keeps live collection separate across a language switch',async()=>{
  const {q,respond,check}=await open(initial)
  function guide(tr:boolean){
   // Scope the assertions to the first card, not the separate input guide or sensor navigation.
   const card=document.querySelector<HTMLElement>('section.panel.guide')!
   const heading=within(card).getByRole('heading').textContent
   const text=card.textContent
   expect.soft(heading).toBe(tr?'İzole laboratuvarda ilk demo':'First demo in an isolated lab')
   expect.soft(text).not.toMatch(/Npcap|PowerShell|sensor\/README|Start and stop|başlatıp durdurun/i)
   expect.soft(text).toMatch(tr?/Yalnızca sentetik olarak işaretlenmiş örneği/i:/only the labelled synthetic sample/i)
   expect.soft(text).toContain('data/samples/auth_and_network_synthetic.json')
   expect.soft(text).toContain(tr?'Genel JSON':'Generic JSON')
   expect.soft(text).toMatch(tr?/Son görevler.*durumu kontrol edin/:/Check the job status in Recent jobs/)
   expect.soft(text).toMatch(tr?/kabul edilmesi.*eşleşmesini garanti etmez/:/Accepted records do not guarantee a rule match/)
   expect.soft(text).toMatch(tr?/Tespitler.*bulgu varsa.*kanıt.*inceleyin/:/If Detections shows a finding, review.*evidence/)
   expect.soft(text).toMatch(tr?/Canlı veri toplama ayrı yetki gerektirir.*demo ve kontrollü pilot kapsamı dışındadır/i
    :/Live collection requires separate authorization.*outside the demo and controlled pilot/i)
   expect(card.querySelector('button, a, input, select')).toBeNull()
   check(1)
  }
  guide(initial==='tr')
  await respond(0,page([]))
  expect(q.getByText(labels[initial].empty)).toBeTruthy()
  const selector=screen.getByRole('combobox',{name:initial==='tr'?'Arayüz dili':'Interface language'})
  await act(async()=>{fireEvent.change(selector,{target:{value:initial==='tr'?'en':'tr'}})})
  guide(initial!=='tr')
 })
}
