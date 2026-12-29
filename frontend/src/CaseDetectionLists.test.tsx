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
