import {act, cleanup, fireEvent, render, screen, waitFor, within} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'
import fixture from './features/cases/priorityRouterFixture.json'

// Captured from the repository's GET/PATCH cases router with in-memory auth/ORM/audit doubles;
// all four GET/PATCH bodies differ only by priority (and GET vs PATCH updated_at).
const values=['p1','p2','p3','p4'] as const
type Priority=typeof values[number]
const id=fixture.get.id
const actor={id:'00000000-0000-0000-0000-000000000001',organization_id:'00000000-0000-0000-0000-000000000002',full_name:'Offline analyst',email:'fixture@example.invalid',roles:['analyst'],is_active:true}
const assignee={id:actor.id,full_name:actor.full_name,email:actor.email}
const words={
 en:{priority:'Case priority',status:'Case status',assignee:'Assignee',save:'Priority saved.',saving:'Saving priority…',error:'Priority change not confirmed.',close:'Close'},
 tr:{priority:'Vaka önceliği',status:'Vaka durumu',assignee:'Sorumlu analist',save:'Öncelik kaydedildi.',saving:'Öncelik kaydediliyor…',error:'Öncelik değişikliği doğrulanamadı.',close:'Kapat'},
}
const getCase=(priority:Priority)=>({...fixture.get,priority})
const ack=(priority:string)=>({...fixture.ack,priority})
type PatchHandler=(body:Record<string,unknown>)=>Response|Promise<Response>
const json=(value:unknown,status=200)=>Response.json(value,{status})
const errors={
 '400':()=>json(fixture.invalid400.body,400),
 '422':()=>json(fixture.invalid422.body,422),
 '409':()=>json({error:{code:'conflict',message:'Synthetic conflict'}},409),
 '503':()=>json({error:{code:'unavailable',message:'Synthetic unavailable'}},503),
 'network':()=>Promise.reject(new Error('Synthetic network failure')),
 'empty ACK':()=>json({}),
 'missing id':()=>json({priority:'p2',updated_at:fixture.ack.updated_at}),
 'wrong id':()=>json({...ack('p2'),id:'different-case'}),
 'wrong priority':()=>json(ack('p4')),
 'uppercase ACK':()=>json(ack('P2')),
 'missing timestamp':()=>json({id,priority:'p2'}),
 'invalid timestamp':()=>json({...ack('p2'),updated_at:'never'}),
 'null ACK':()=>json(null),
 '204 ACK':()=>new Response(null,{status:204}),
 'invalid JSON':()=>new Response('not JSON',{status:200}),
}
afterEach(()=>{cleanup();vi.unstubAllGlobals();localStorage.clear();history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')})

async function open(language:keyof typeof words,initial:Priority,handler:PatchHandler,readonly=false){
 localStorage.setItem('sentinel-language',language)
 history.replaceState(null,'','#/cases')
 const patches:Record<string,unknown>[]=[],calls:string[]=[]
 const request=vi.fn(async(input:RequestInfo|URL,init?:RequestInit)=>{
   const url=new URL(String(input),'http://fixture.invalid'),path=url.pathname,method=init?.method??'GET'
   if(path==='/api/v1/auth/refresh')return json({access_token:'fixture-token',user:{...actor,roles:readonly?['auditor']:actor.roles}})
   if(path==='/api/v1/cases/assignees')return json([assignee])
   if(path==='/api/v1/cases')return json({items:[getCase(initial)],page:1,page_size:100,total:1})
   if(path==='/api/v1/cases/'+id){
     calls.push(method)
     if(method==='PATCH'){
       const body=JSON.parse(String(init?.body));patches.push(body);return handler(body)
     }
     return json(getCase(initial))
   }
   // No other writes or external connections are allowed in this fixture.
   if(method!=='GET')throw Error('Unexpected write '+method+' '+path)
   return json({items:[],total:0})
 })
 vi.stubGlobal('fetch',request)
 render(<App/>)
 fireEvent.click(await screen.findByRole('button',{name:fixture.get.title}))
 const dialog=await screen.findByRole('dialog')
 const q=within(dialog),t=words[language]
 const select=await q.findByRole('combobox',{name:t.priority}) as HTMLSelectElement
 return {dialog,q,select,patches,calls,t,request}
}
async function choose(select:HTMLSelectElement,label:string){
 const option=Array.from(select.options).find(o=>o.textContent===label)!
 expect(option).toBeTruthy()
 await act(async()=>{fireEvent.change(select,{target:{value:option.value}})})
}
const expectPriority=(select:HTMLSelectElement,p:Priority)=>{
 expect(select.value).toBe(p)
 expect(select.selectedOptions[0]?.textContent).toBe(p.toUpperCase())
}
for(const language of ['en','tr'] as const){
 for(const initial of values){
   it(language+' renders the exact saved '+initial+' and keeps uppercase labels/lowercase values',async()=>{
     const {select,q,t,calls}=await open(language,initial,()=>{throw Error('Unexpected PATCH')})
     expectPriority(select,initial)
     expect(Array.from(select.options).map(o=>[o.value,o.textContent])).toEqual(values.map(p=>[p,p.toUpperCase()]))
     expect(Array.from((q.getByRole('combobox',{name:t.status}) as HTMLSelectElement).options).map(o=>o.value)).toEqual(['new','investigating','resolved','false-positive'])
     expect(Array.from((q.getByRole('combobox',{name:t.assignee}) as HTMLSelectElement).options).map(o=>o.value)).toEqual(['',actor.id])
     expect(calls).toEqual(['GET'])
   })
   for(const next of values.filter(p=>p!==initial)){
     it(language+' roundtrips '+initial+' → '+next+' through actual HTTP adapter and captured router ACK',async()=>{
       const {select,q,t,patches,calls}=await open(language,initial,body=>
         values.includes(body.priority as Priority)?json(ack(String(body.priority))):json(fixture.invalid400.body,400))
       await choose(select,next.toUpperCase())
       expect(patches).toEqual([{priority:next}])
       await q.findByText(t.save)
       expectPriority(select,next)
       expect(q.queryByRole('alert')).toBeNull()
       expect(calls).toEqual(['GET','PATCH'])
       fireEvent.click(q.getByRole('button',{name:t.close}))
       await waitFor(()=>expect(screen.queryByRole('dialog')).toBeNull())
       expect((screen.getByRole('combobox',{name:t.priority}) as HTMLSelectElement).value).toBe(next)
     })
   }
 }
 for(const [name,reply] of Object.entries(errors)){
   it(language+' keeps previous visible priority on '+name+' and never claims Saved',async()=>{
     const {select,q,t,patches,calls}=await open(language,'p3',reply)
     await choose(select,'P2')
     const alert=q.getByRole('alert')
     expect(alert.textContent).toContain(t.error)
     expect(q.queryByText(t.save)).toBeNull()
     expectPriority(select,'p3')
     expect(select.disabled).toBe(false)
     expect(patches).toEqual([{priority:'p2'}])
     expect(calls).toEqual(['GET','PATCH'])
     fireEvent.click(q.getByRole('button',{name:t.close}))
     expect((screen.getByRole('combobox',{name:t.priority}) as HTMLSelectElement).value).toBe('p3')
   })
 }
 it(language+' holds confirmed priority during pending PATCH and announces only confirmed success',async()=>{
   let resolve!:(res:Response)=>void
   const pending=new Promise<Response>(r=>{resolve=r})
   const {select,q,t,patches,calls}=await open(language,'p3',()=>pending)
   select.focus()
   await choose(select,'P1')
   expect(select.disabled).toBe(true)
   expectPriority(select,'p3')
   const live=q.getByText(t.saving)
   expect(live.getAttribute('role')).toBe('status')
   expect(live.getAttribute('aria-live')).toBe('polite')
   expect(q.queryByText(t.save)).toBeNull()
   await act(async()=>{fireEvent.change(select,{target:{value:'p2'}})})
   expect(patches).toEqual([{priority:'p1'}])
   await act(async()=>resolve(json(ack('p1'))))
   expectPriority(select,'p1')
   expect(select.disabled).toBe(false)
   expect(q.getByText(t.save).getAttribute('role')).toBe('status')
   expect(calls).toEqual(['GET','PATCH'])
 })
 it(language+' keeps read-only drawer priority correct without a write',async()=>{
   const {select,calls}=await open(language,'p4',()=>{throw Error('Unexpected PATCH')},true)
   expectPriority(select,'p4')
   expect(select.disabled).toBe(true)
   expect(calls).toEqual(['GET'])
 })
}
