import {act, cleanup, fireEvent, render, within} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'

// Resolve the session in memory. Only the read-only lists use the HTTP adapter.
vi.mock('./services/http',async original=>{
 const http=await original<typeof import('./services/http')>()
 return {...http,api:(path:string,init?:RequestInit)=>path==='/auth/refresh'
  ?Promise.resolve({access_token:'fixture',user:{id:'reader',organization_id:'offline',
   full_name:'Fixture',email:'reader@example.invalid',roles:['auditor'],is_active:true}})
  :http.api(path,init)}
})

afterEach(()=>{
 cleanup();vi.useRealTimers();vi.restoreAllMocks();vi.unstubAllGlobals();localStorage.clear()
 history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')
})

const row=(n:number)=>({
 id:'00000000-0000-4000-8000-00000000000'+n,title:'Synthetic row '+n,severity:'high',
 created_at:'2026-12-28T12:00:00Z',updated_at:'2026-12-28T12:00:00Z',detector_kind:'rule',
 status:'investigating',priority:'p2',assigned_to:null,
})
const page=(items:unknown[])=>({items,total:items.length,page:1,page_size:100})
const invalid:[string,unknown][]=[
 ['missing items',{total:0,page:1,page_size:100}],['null items',{items:null}],
 ['object items',{items:{}}],['string items',{items:'invalid'}],['mixed rows',page([row(3),null])],
]

async function open(section:'cases'|'detections',language:'tr'|'en'){
 vi.useFakeTimers({toFake:['setInterval','clearInterval','setTimeout','clearTimeout']})
 localStorage.setItem('sentinel-language',language)
 history.replaceState(null,'','#/'+section)
 const calls:Array<(response:Response)=>void>=[],unexpected:string[]=[]
 vi.stubGlobal('fetch',vi.fn(async(url:string,init?:RequestInit)=>{
  const method=init?.method??'GET'
  if(method==='GET'&&init?.body==null){
   if(url==='/api/v1/'+section+'?page_size=100')return new Promise<Response>(resolve=>calls.push(resolve))
   if(url==='/api/v1/detections?page_size=30')return Response.json({items:[],total:0})
   if(url==='/api/v1/cases/pending-approvals')return Response.json({items:[],waiting_for_me:0})
  }
  unexpected.push(method+' '+url)
  throw Error('Unexpected fixture request')
 }))
 await act(async()=>{render(<App/>)})
 const panel=document.querySelector<HTMLElement>('main .data-panel')!
 const q=within(panel),tr=language==='tr'
 const check=(count:number)=>{expect(unexpected).toEqual([]);expect(calls).toHaveLength(count)}
 const reply=async(index:number,value:unknown,status=200)=>{
  await act(async()=>{calls[index](Response.json(value,{status}))})
 }
 const refresh=()=>fireEvent.click(q.getByRole('button',{name:tr?'Yenile':'Refresh'}))
 const rows=()=>Array.from(panel.querySelectorAll('tbody tr'),r=>r.querySelector('b')?.textContent)
 const error=()=>{
  expect(q.getByRole('alert').textContent).toContain(tr?'Liste güncellenemedi':'Could not update the list')
  expect(panel.querySelector('.empty,.ops-board,.loading-lines')).toBeNull()
 }
 const empty=(filtered=false)=>{
  const text=q.getByRole('status').textContent
  const cases=section==='cases'
  expect(text).toContain(filtered
   ?(tr?(cases?'Yüklenen vakalar':'Yüklenen bulgular'):(cases?'No loaded cases':'No loaded findings'))
   :(tr?(cases?'Bu sorguda vaka':'Bu sorguda bulgu'):(cases?'No cases returned for this query':'No findings returned for this query')))
  if(filtered)expect(text).toContain(tr?'arama ve filtrelerle':'search and filters')
  expect(text).toContain(tr?'tehdit olmadığı anlamına gelmez':'does not rule out threats')
  expect(q.queryByRole('alert')).toBeNull()
  expect(q.queryByRole('table')).toBeNull()
 }
 check(1)
 expect(q.getByRole('status').textContent).toContain(tr?'Yükleniyor':'Loading')
 expect(panel.querySelector('.empty,.ops-board')).toBeNull()
 return {q,panel,reply,refresh,rows,error,empty,check}
}

for(const section of ['cases','detections'] as const)for(const language of ['en','tr'] as const){
 const prefix=section+' '+language+' '
 it(prefix+'accepts a bare array and an items-only page without requiring pagination metadata',async()=>{
  const x=await open(section,language)
  await x.reply(0,[row(2),row(1)])
  expect(x.rows()).toEqual(['Synthetic row 2','Synthetic row 1'])
  x.refresh();await x.reply(1,{items:[row(3)]})
  expect(x.rows()).toEqual(['Synthetic row 3'])
  expect(x.q.queryByRole('alert')).toBeNull();x.check(2)
 })
 it(prefix+'marks a held refresh after confirmed zero as pending, then clears the error on recovery',async()=>{
  const x=await open(section,language)
  await x.reply(0,page([]))
  x.refresh()
  expect(x.q.getByRole('status').textContent).toContain(language==='tr'?'Liste yenileniyor':'Refreshing list')
  expect(x.panel.querySelector('.empty,.ops-board,[role="alert"]')).toBeNull()
  await x.reply(1,{},503)
  x.error()
  x.refresh();await x.reply(2,page([row(1)]))
  expect(x.rows()).toEqual(['Synthetic row 1'])
  expect(x.q.queryByRole('alert')).toBeNull();x.check(3)
 })
 it.each(invalid)(prefix+'rejects %s on first GET and accepts a valid page on retry',async(_,bad)=>{
  const x=await open(section,language)
  await x.reply(0,bad)
  x.error();expect(x.rows()).toEqual([])
  x.refresh()
  expect(x.panel.querySelector('.empty,.ops-board')).toBeNull()
  await x.reply(1,page([row(1)]))
  expect(x.q.queryByRole('alert')).toBeNull()
  expect(x.rows()).toEqual(['Synthetic row 1']);x.check(2)
 })
 it(prefix+'keeps raw arrays and pages distinct from filtered and confirmed empty results',async()=>{
  const x=await open(section,language)
  await x.reply(0,[]);x.empty()
  x.refresh();await x.reply(1,page([row(2),row(1)]))
  const search=x.q.getByRole('textbox')
  fireEvent.change(search,{target:{value:'no-such-title'}})
  x.empty(true)
  fireEvent.change(search,{target:{value:''}})
  expect(x.rows()).toEqual(['Synthetic row 2','Synthetic row 1'])
  const filter=x.q.getAllByRole('combobox')[0]
  fireEvent.change(filter,{target:{value:section==='cases'?'resolved':'low'}})
  x.empty(true)
  fireEvent.change(filter,{target:{value:''}})
  x.refresh();await x.reply(2,page([]));x.empty()
  x.refresh();await x.reply(3,{})
  x.error();x.check(4)
 })
 it(prefix+'retains confirmed order across malformed and failed refreshes until a fresh GET',async()=>{
  const x=await open(section,language)
  await x.reply(0,page([row(2),row(1)]))
  let index=1
  for(const [bad,status] of [[{},200],[{items:false},200],[{items:{}},200],[{},503]] as const){
   x.refresh()
   expect(x.panel.querySelector('.empty,.ops-board')).toBeNull()
   expect.soft(x.q.getByRole('status').textContent).toContain(language==='tr'?'Liste yenileniyor':'Refreshing list')
   await x.reply(index++,bad,status)
   x.error()
   expect(x.q.getByRole('alert').textContent).toContain(language==='tr'?'Son doğrulanan':'Last confirmed')
   expect(x.rows()).toEqual(['Synthetic row 2','Synthetic row 1'])
  }
  x.refresh();await x.reply(index++,[row(3)])
  expect(x.rows()).toEqual(['Synthetic row 3'])
  expect(x.q.queryByRole('alert')).toBeNull();x.check(index)
 })
 it(prefix+'never labels a failed read as an empty filter result or lets a late response overwrite recovery',async()=>{
  const x=await open(section,language)
  await x.reply(0,page([row(1)]))
  const search=x.q.getByRole('textbox')
  fireEvent.change(search,{target:{value:'unmatched'}})
  x.refresh();await x.reply(1,{items:null})
  x.error()
  fireEvent.change(search,{target:{value:''}})
  expect(x.rows()).toEqual(['Synthetic row 1'])
  x.refresh();x.refresh()
  await x.reply(3,page([row(2)]));await x.reply(2,{})
  expect(x.rows()).toEqual(['Synthetic row 2'])
  expect(x.q.queryByRole('alert')).toBeNull();x.check(4)
 })
 if(section==='detections')it(prefix+'keeps a pending poll separate from a failed or confirmed empty list',async()=>{
  const x=await open(section,language)
  await x.reply(0,page([row(1)]))
  act(()=>vi.advanceTimersByTime(5000))
  x.check(2);expect(x.rows()).toEqual(['Synthetic row 1'])
  expect(x.panel.querySelector('.empty,[role="alert"]')).toBeNull()
  expect.soft(x.panel.querySelector('[aria-busy="true"]')).toBeTruthy()
  await x.reply(1,{items:null});x.error()
  expect(x.panel.querySelector('[aria-busy="true"]')).toBeNull()
  expect(x.rows()).toEqual(['Synthetic row 1'])
  act(()=>vi.advanceTimersByTime(5000));x.error()
  await x.reply(2,page([]));x.empty();x.check(3)
 })
}

for(const section of ['cases','detections'] as const)for(const language of ['tr','en'] as const){
 const prefix=`${section} ${language} list scope `
 const tr=language==='tr'
 const previous=tr?'Sayılar önceki yüklemeye ait.':'Counts are from the previous load.'
 const unavailable=tr?'Sayılar kullanılamıyor.':'Counts unavailable.'
 const refreshing=tr?'Liste yenileniyor':'Refreshing list'
 const scope=(x:Awaited<ReturnType<typeof open>>,counts?:[number,number],stale=false)=>{
  const note=x.q.getByText(tr?/İlk 100 kayda kadar yüklenir/:/Up to the first 100 records are loaded/)
  expect(note.textContent).toContain(tr?'Arama ve filtreler yalnızca yüklenen kayıtlara uygulanır.':'Search and filters apply only to loaded records.')
  expect(note.textContent).toContain(tr?'Sunucu toplamı bilinmiyor.':'Server total unknown.')
  expect(note.closest('[hidden],[aria-hidden="true"],details,nav')).toBeNull()
  const status=x.q.getByRole('status',{name:tr?'Liste kapsamı':'List scope'})
  expect(status.getAttribute('aria-atomic')).toBe('true')
  expect(status.getAttribute('aria-describedby')).toBe(note.id)
  const text=status.textContent!
  expect(text.includes(previous)).toBe(stale)
  if(counts){
   const [n,m]=counts
   expect(text).toContain(tr?`Yüklenen ${n} · Eşleşen ${m}`:`Loaded ${n} · Matched ${m}`)
   expect(text).not.toContain(unavailable)
  }else{
   expect(text).toContain(unavailable)
   expect(text).not.toMatch(/\d/)
  }
  return text
 }
 const records=(n:number,label='batch')=>Array.from({length:n},(_,i)=>({
  ...row(i+1),id:'00000000-0000-4000-8000-'+String(i+1).padStart(12,'0'),
  title:label+' '+(i+1),severity:i<32?'high':'low',status:i<32?'investigating':'resolved',
 }))
 const next=(x:Awaited<ReturnType<typeof open>>)=>fireEvent.click(x.q.getByRole('button',{name:tr?'Sonraki':'Next'}))
 const firstId='00000000-0000-4000-8000-0000000000ab'
 const badRows:[string,Record<string,unknown>][]=[
  ['missing id',{id:undefined}],['empty id',{id:''}],['blank id',{id:'  '}],
  ['numeric id',{id:7}],['null id',{id:null}],['duplicate id',{id:firstId}],
  ['same UUID in upper case',{id:firstId.toUpperCase()}],
  ['numeric severity',{severity:3}],['null severity',{severity:null}],
  ['object title',{title:{text:'bad'}}],['boolean title',{title:false}],
 ]
 for(const phase of ['first','refresh'] as const)it.each(badRows)(prefix+`row guard rejects %s on ${phase} GET without accepting partial data`,async(_,bad)=>{
  const x=await open(section,language)
  const retained=phase==='refresh'
  if(retained){
   await x.reply(0,page([row(2),row(1)]))
   x.refresh()
  }
  const mixed=[{...row(4),id:firstId},{...row(5),...bad},row(6)]
  const index=retained?1:0
  await x.reply(index,retained?mixed:page(mixed))
  expect(x.rows()).toEqual(retained?['Synthetic row 2','Synthetic row 1']:[])
  x.error()
  if(retained){
   expect(x.q.getByRole('alert').textContent).toContain(tr?'Son doğrulanan':'Last confirmed')
   scope(x,[2,2],true)
  }else scope(x)
  if(section==='detections')expect(x.q.getByRole<HTMLButtonElement>('button',{name:tr?'CSV olarak dışa aktar':'Export CSV'}).disabled).toBe(true)
  x.refresh();await x.reply(index+1,{items:[row(3)]})
  expect(x.rows()).toEqual(['Synthetic row 3'])
  expect(x.q.queryByRole('alert')).toBeNull();scope(x,[1,1])
  expect(location.hash).toBe('#/'+section);x.check(index+2)
 })
 it(prefix+'row guard keeps equal titles distinct, nullable fields, order and confirmed zero',async()=>{
  const x=await open(section,language)
  const entry=(n:number)=>({...row(n),title:'Same title',assigned_to:null,rule_id:null,rule_version:null,
   model_version:null,score:null,score_kind:null,summary:'Marker '+n,correlation_reason:'Marker '+n})
  const markers=()=>Array.from(x.panel.querySelectorAll('tbody tr'),r=>r.querySelector('small')?.textContent)
  await x.reply(0,[entry(2),entry(1)])
  expect(x.rows()).toEqual(['Same title','Same title'])
  expect(markers()).toEqual(['Marker 2','Marker 1'])
  const search=x.q.getByRole('textbox')
  for(const n of [1,2]){
   fireEvent.change(search,{target:{value:row(n).id}})
   expect(markers()).toEqual(['Marker '+n]);scope(x,[2,1])
  }
  fireEvent.change(search,{target:{value:''}})
  x.refresh();await x.reply(1,page([entry(1),entry(2)]))
  expect(markers()).toEqual(['Marker 1','Marker 2'])
  x.refresh();await x.reply(2,[]);x.empty();scope(x,[0,0])
  expect(location.hash).toBe('#/'+section);x.check(3)
 })
 it(prefix+'row guard rejects a duplicate across slices and retains the second page',async()=>{
  const x=await open(section,language)
  const healthy=records(32)
  await x.reply(0,page(healthy));next(x)
  const mixed=records(32,'replacement')
  mixed[31].id=mixed[0].id
  x.refresh();await x.reply(1,page(mixed))
  expect(x.rows()).toEqual(healthy.slice(25).map(r=>r.title))
  x.error();scope(x,[32,32],true)
  x.refresh();await x.reply(2,page(records(32,'fresh')))
  expect(x.rows()[0]).toBe('fresh 26');scope(x,[32,32]);x.check(3)
 })
 const slice=(x:Awaited<ReturnType<typeof open>>,start:number,n:number,label='batch')=>{
  const end=Math.min(start+24,n)
  const nav=x.q.getByRole('navigation',{name:tr?'Yüklenen satırlar':'Loaded rows'})
  expect.soft(within(nav).getByRole('status').textContent).toContain(`${start}–${end} / ${n}`)
  expect.soft(x.rows()).toEqual(Array.from({length:end-start+1},(_,i)=>label+' '+(start+i)))
 }
 for(const n of [32,60])it.each(['success','503','malformed'])(prefix+`page position on manual refresh with ${n} rows after %s`,async outcome=>{
  const x=await open(section,language)
  const csv=(disabled:boolean)=>{
   if(section==='detections')expect(x.q.getByRole<HTMLButtonElement>('button',{name:tr?'CSV olarak dışa aktar':'Export CSV'}).disabled).toBe(disabled)
  }
  await x.reply(0,page(records(n,'batch A')))
  fireEvent.change(x.q.getByRole('textbox'),{target:{value:'batch'}})
  next(x);if(n===60)next(x)
  const start=n===32?26:51
  slice(x,start,n,'batch A');csv(false)
  const hold=()=>{
   x.refresh()
   expect(scope(x,[n,n],true)).toContain(refreshing)
   expect(x.panel.querySelector('table,nav,.ops-board,[data-case-trigger],[data-finding-trigger]')).toBeNull()
   csv(true)
  }
  hold()
  if(outcome!=='success'){
   if(outcome==='503')await x.reply(1,{},503)
   else await x.reply(1,{items:null})
   x.error();slice(x,start,n,'batch A');scope(x,[n,n],true);csv(true)
   hold()
  }
  const index=outcome==='success'?1:2
  await x.reply(index,page(records(n,'batch B')))
  slice(x,start,n,'batch B');scope(x,[n,n]);csv(false)
  expect(x.q.queryByRole('alert')).toBeNull();x.check(index+1)
 })
 it(prefix+'page position clamps permanently on shrink, resets on filter and confirmed empty',async()=>{
  const x=await open(section,language)
  await x.reply(0,page(records(60)))
  next(x);next(x);slice(x,51,60)
  x.refresh();await x.reply(1,page(records(32)));slice(x,26,32)
  x.refresh();await x.reply(2,page(records(60)));slice(x,26,60)
  const filter=x.q.getAllByRole('combobox')[0]
  fireEvent.change(filter,{target:{value:section==='cases'?'investigating':'high'}})
  slice(x,1,32);scope(x,[60,32])
  next(x);x.refresh()
  fireEvent.change(filter,{target:{value:''}})
  await x.reply(3,page(records(60)));slice(x,1,60)
  next(x);x.refresh();await x.reply(4,page([]))
  x.empty();scope(x,[0,0]);expect(x.q.queryByRole('navigation')).toBeNull()
  x.refresh();await x.reply(5,page(records(60)));slice(x,1,60);x.check(6)
 })
 if(section==='detections')it(prefix+'page position stays clamped after a silent shrink and regrowth',async()=>{
  const x=await open(section,language)
  await x.reply(0,page(records(60)))
  next(x);next(x)
  act(()=>vi.advanceTimersByTime(5000))
  slice(x,51,60);scope(x,[60,60],true)
  await x.reply(1,page(records(32)));slice(x,26,32)
  act(()=>vi.advanceTimersByTime(5000))
  await x.reply(2,page(records(60)));slice(x,26,60);x.check(3)
 })
 it(prefix+'counts the whole loaded page across local slices, even when the pager disappears',async()=>{
  const x=await open(section,language)
  const items=Array.from({length:100},(_,i)=>({...row(i),id:'00000000-0000-4000-8000-'+String(i).padStart(12,'0'),
   title:(i<32?'group ':'other ')+i,severity:i<25?'high':'low',status:i<25?'investigating':'resolved'}))
  await x.reply(0,{...page(items),total:9876})
  scope(x,[100,100])
  const search=x.q.getByRole('textbox')
  const change=(value:string)=>fireEvent.change(search,{target:{value}})
  change('group')
  scope(x,[100,32])
  const nav=within(x.q.getByRole('navigation',{name:tr?'Yüklenen satırlar':'Loaded rows'}))
  expect(nav.getByRole('status').textContent).toContain('1–25 / 32')
  fireEvent.click(nav.getByRole('button',{name:tr?'Sonraki':'Next'}))
  expect(nav.getByRole('status').textContent).toContain('26–32 / 32')
  expect(x.rows()).toHaveLength(7);scope(x,[100,32])
  fireEvent.change(x.q.getAllByRole('combobox')[0],{target:{value:section==='cases'?'investigating':'high'}})
  expect(x.q.queryByRole('navigation')).toBeNull()
  expect(x.rows()).toHaveLength(25);scope(x,[100,25])
  search.focus();change('group 24');scope(x,[100,1])
  change('group 31');scope(x,[100,0]);x.empty(true)
  expect(document.activeElement).toBe(search)
  expect(x.panel.textContent).not.toContain('9876')
  x.check(1)
 })
 it(prefix+'distinguishes no valid page from retained confirmed zero and recovers',async()=>{
  const x=await open(section,language)
  scope(x)
  await x.reply(0,{},503);x.error();scope(x)
  x.refresh();scope(x)
  await x.reply(1,{items:null});x.error();scope(x)
  x.refresh();await x.reply(2,[]);scope(x,[0,0]);x.empty()
  x.refresh();expect(scope(x,[0,0],true)).toContain(refreshing)
  await x.reply(3,{},503);x.error();scope(x,[0,0],true)
  x.refresh();await x.reply(4,{items:[row(1)]})
  scope(x,[1,1]);expect(x.q.queryByRole('alert')).toBeNull();x.check(5)
 })
 it(prefix+'recounts the previous rows under current filters and ignores a late response',async()=>{
  const x=await open(section,language)
  await x.reply(0,{items:[row(1),row(2)],total:-1})
  x.refresh();expect(scope(x,[2,2],true)).toContain(refreshing)
  await x.reply(1,{items:{}});x.error();scope(x,[2,2],true)
  fireEvent.change(x.q.getByRole('textbox'),{target:{value:'row 2'}})
  scope(x,[2,1],true)
  x.refresh();x.refresh()
  await x.reply(3,{items:[row(3)],total:3.5});scope(x,[1,0]);x.empty(true)
  await x.reply(2,page([row(2)]));scope(x,[1,0]);x.check(4)
 })
 if(section==='detections')it(prefix+'marks a silent poll and failed snapshot as previous until the next success',async()=>{
  const x=await open(section,language)
  await x.reply(0,[row(1),row(2)])
  act(()=>vi.advanceTimersByTime(5000))
  expect(scope(x,[2,2],true)).toContain(refreshing)
  expect(x.rows()).toHaveLength(2)
  await x.reply(1,{},503);x.error();scope(x,[2,2],true)
  act(()=>vi.advanceTimersByTime(5000));scope(x,[2,2],true)
  await x.reply(2,page([]));scope(x,[0,0]);x.empty();x.check(3)
 })
}

async function openExport(language:'en'|'tr'){
 const files:string[]=[]
 const create=vi.fn(()=>'blob:fixture'),revoke=vi.fn()
 vi.stubGlobal('Blob',class {constructor(parts:BlobPart[]){files.push(parts.join(''))}})
 vi.stubGlobal('URL',class extends URL {static createObjectURL=create;static revokeObjectURL=revoke})
 const click=vi.spyOn(HTMLAnchorElement.prototype,'click').mockImplementation(()=>{})
 const x=await open('detections',language)
 const button=()=>x.q.getByRole<HTMLButtonElement>('button',{name:language==='tr'?'CSV olarak dışa aktar':'Export CSV'})
 const blocked=()=>{
  const count=files.length
  const csv=button()
  csv.click()
  expect.soft(csv.disabled).toBe(true)
  expect.soft(files).toHaveLength(count)
  expect.soft(create).toHaveBeenCalledTimes(count)
  expect.soft(click).toHaveBeenCalledTimes(count)
  expect.soft(revoke).toHaveBeenCalledTimes(count)
 }
 const read=()=>{
  const count=files.length
  expect(button().disabled).toBe(false)
  button().click()
  expect(files).toHaveLength(count+1)
  expect(create).toHaveBeenCalledTimes(count+1)
  expect(click).toHaveBeenCalledTimes(count+1)
  expect(revoke).toHaveBeenCalledWith('blob:fixture')
  return files[count].split('\r\n')
 }
 return {...x,button,blocked,read}
}

for(const lang of ['en','tr'] as const){
 for(const mode of ['manual','poll'] as const){
  it.each([503,200])(`detections CSV ${lang} blocks ${mode} refresh while pending and after %i with invalid items`,async status=>{
   const x=await openExport(lang)
   x.blocked()
   await x.reply(0,page([row(1)]))
   expect(x.read()[1]).toContain('Synthetic row 1')
   if(mode==='manual')x.refresh()
   else act(()=>vi.advanceTimersByTime(5000))
   x.check(2)
   if(mode==='poll')expect(x.rows()).toEqual(['Synthetic row 1'])
   x.blocked()
   await x.reply(1,{items:null},status)
   x.error();expect(x.rows()).toEqual(['Synthetic row 1'])
   x.blocked()
   x.refresh();x.blocked()
   await x.reply(2,page([row(2)]))
   expect(x.q.queryByRole('alert')).toBeNull()
   const fresh=x.read()
   expect(fresh).toHaveLength(2)
   expect(fresh[1]).toContain('Synthetic row 2')
   expect(fresh.join('')).not.toContain('Synthetic row 1')
   x.check(3)
  })
 }
 it(`detections CSV ${lang} keeps filtered order, locale and literal cells and blocks empty results`,async()=>{
  const x=await openExport(lang)
  await x.reply(0,[row(1),{...row(2),severity:'critical',summary:'=sample "text"'},{...row(3),title:'Other'}])
  const search=x.q.getByRole('textbox')
  fireEvent.change(search,{target:{value:'absent'}})
  x.empty(true);x.blocked()
  fireEvent.change(search,{target:{value:'Synthetic row'}})
  fireEvent.change(x.q.getAllByRole('combobox')[1],{target:{value:'priority'}})
  expect(x.rows()).toEqual(['Synthetic row 2','Synthetic row 1'])
  const lines=x.read()
  expect(lines).toHaveLength(3)
  expect(lines[0]).toContain(lang==='tr'?'\ufeff"Bulgu"':'\ufeff"Finding"')
  expect(lines[1]).toContain(lang==='tr'?'"Synthetic row 2","KRİTİK"':'"Synthetic row 2","CRITICAL"')
  expect(lines[1]).toContain(`"'=sample ""text"""`)
  expect(lines[2]).toContain('Synthetic row 1')
  x.refresh();await x.reply(1,[])
  x.empty();x.blocked();x.check(2)
 })
 it(`detections CSV ${lang} explains scope and stale rows on the button`,async()=>{
  const x=await openExport(lang)
  await x.reply(0,[row(1)])
  x.refresh();await x.reply(1,{},503)
  const note=x.q.getByText(lang==='tr'?/CSV yalnızca yüklenen ve filtrelerle eşleşen satırları/:/CSV includes only loaded rows that match the filters/)
  expect(note.textContent).toContain(lang==='tr'?'eski satırlar dışa aktarılamaz':'Previous rows cannot be exported')
  expect(note.id).toBeTruthy()
  expect(x.button().getAttribute('aria-describedby')).toBe(note.id)
  x.check(2)
 })
}
