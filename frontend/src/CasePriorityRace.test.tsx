import {act, cleanup, fireEvent, render, screen, waitFor, within} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import App, {CaseDetail} from './App'
import {setAccessToken,setHttpLanguage} from './services/http'
import fixture from './features/cases/priorityRouterFixture.json'

const id=fixture.get.id,otherId='00000000-0000-0000-0000-0000000000bd'
const actor={id:'00000000-0000-0000-0000-000000000001',organization_id:'00000000-0000-0000-0000-000000000002',full_name:'Offline analyst',email:'fixture@example.invalid',roles:['analyst'],is_active:true}
const assignee={id:actor.id,full_name:actor.full_name,email:actor.email}
const words={
 en:{priority:'Case priority',refresh:'Refresh response progress',saved:'Priority saved.',saving:'Saving priority…',unconfirmed:'Priority change not confirmed.',stale:'Could not refresh case details. Last available case details are shown.'},
 tr:{priority:'Vaka önceliği',refresh:'Müdahale durumunu yenile',saved:'Öncelik kaydedildi.',saving:'Öncelik kaydediliyor…',unconfirmed:'Öncelik değişikliği doğrulanamadı.',stale:'Vaka bilgileri yenilenemedi. Son alınan vaka bilgileri gösteriliyor.'},
}
const get=(priority='p3',caseId=id)=>({...fixture.get,id:caseId,priority,title:caseId===id?fixture.get.title:'Other synthetic case'})
const ack=(priority='p2',caseId=id)=>({...fixture.ack,id:caseId,priority})
const json=(value:unknown,status=200)=>Response.json(value,{status})
const failure=()=>json({error:{code:'unavailable',message:'Synthetic read failure'}},503)
const conflict=()=>json({error:{code:'conflict',message:'Synthetic write conflict'}},409)
function deferred(){
 let resolve!:(response:Response)=>void
 const promise=new Promise<Response>(r=>{resolve=r})
 return {promise,finish:async(res:Response)=>{await act(async()=>resolve(res))}}
}
type Reply=()=>Response|Promise<Response>
afterEach(()=>{cleanup();vi.unstubAllGlobals();localStorage.clear();history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')})
function stub(reads:Reply[],writes:Reply[]){
 const calls:{method:string;id:string;body?:unknown}[]=[]
 const request=vi.fn(async(input:RequestInfo|URL,init?:RequestInit)=>{
   const path=new URL(String(input),'http://fixture.invalid').pathname,method=init?.method??'GET'
   if(path==='/api/v1/auth/refresh')return json({access_token:'fixture-token',user:actor})
   if(path==='/api/v1/cases/assignees')return json([assignee])
   if(path==='/api/v1/cases')return json({items:[get()],page:1,page_size:100,total:1})
   if(path==='/api/v1/cases/'+id||path==='/api/v1/cases/'+otherId){
     const body=init?.body?JSON.parse(String(init.body)):undefined
     const caseId=path.split('/').slice(-1)[0]
     calls.push({method,id:caseId,body})
     const reply=method==='GET'?reads.shift():method==='PATCH'?writes.shift():undefined
     if(!reply)throw Error('Unexpected fixture request '+method+' '+path)
     return reply()
   }
   if(method!=='GET')throw Error('Unexpected write '+method+' '+path)
   return json({items:[],total:0})
 })
 vi.stubGlobal('fetch',request)
 return {calls,request,methods:()=>calls.map(c=>c.method)}
}
async function open(language:keyof typeof words,reads:Reply[],writes:Reply[]){
 localStorage.setItem('sentinel-language',language);history.replaceState(null,'','#/cases')
 const network=stub([()=>json(get()),...reads],writes)
 render(<App/>)
 fireEvent.click(await screen.findByRole('button',{name:fixture.get.title}))
 const dialog=await screen.findByRole('dialog'),q=within(dialog),t=words[language]
 await q.findByRole('combobox',{name:t.priority})
 return {...network,q,t,priority:()=>q.getByRole('combobox',{name:t.priority}) as HTMLSelectElement,
   listPriority:()=>within(screen.getByRole('main')).getByRole('combobox',{name:t.priority}) as HTMLSelectElement,
   refresh:async()=>{await act(async()=>fireEvent.click(q.getByRole('button',{name:t.refresh})))},
   choose:async(priority:string)=>{await act(async()=>fireEvent.change(q.getByRole('combobox',{name:t.priority}),{target:{value:priority}}))}}
}
for(const language of ['en','tr'] as const){
 for(const [label,oldResponse] of [['success',()=>json(get())],['failure',failure]] as const){
   it(language+' ignores an older GET '+label+' after confirmed PATCH, then accepts fresh GET',async()=>{
     const old=deferred()
     const x=await open(language,[()=>old.promise,()=>json(get('p4'))],[()=>json(ack())])
     await x.refresh();expect(x.methods()).toEqual(['GET','GET'])
     await x.choose('p2');expect(x.priority().value).toBe('p2');expect(x.listPriority().value).toBe('p2')
     expect(x.q.getByText(x.t.saved).getAttribute('aria-live')).toBe('polite')
     await old.finish(oldResponse())
     expect(x.priority().value).toBe('p2');expect(x.listPriority().value).toBe('p2')
     expect(x.q.getByText(x.t.saved)).toBeTruthy();expect(x.q.queryByRole('alert')).toBeNull()
     await x.refresh()
     expect(x.priority().value).toBe('p4');expect(x.q.queryByText(x.t.saved)).toBeNull()
     expect(x.q.queryByRole('alert')).toBeNull();expect(x.methods()).toEqual(['GET','GET','PATCH','GET'])
     expect(x.calls[2].body).toEqual({priority:'p2'})
   })
   it(language+' latest overlapping refresh wins against older GET '+label,async()=>{
     const old=deferred()
     const x=await open(language,[()=>old.promise,()=>json(get('p4'))],[])
     await x.refresh();await x.refresh();expect(x.priority().value).toBe('p4')
     await old.finish(oldResponse())
     expect(x.priority().value).toBe('p4');expect(x.q.queryByRole('alert')).toBeNull()
     expect(x.methods()).toEqual(['GET','GET','GET'])
   })
 }
 it(language+' clears a refresh failure that completed before a valid PATCH ACK',async()=>{
   const old=deferred(),write=deferred()
   const x=await open(language,[()=>old.promise],[()=>write.promise])
   await x.refresh();await x.choose('p2')
   expect(x.q.getByText(x.t.saving)).toBeTruthy()
   await old.finish(failure());expect(x.q.getByRole('alert')).toBeTruthy()
   await write.finish(json(ack()))
   expect(x.priority().value).toBe('p2');expect(x.listPriority().value).toBe('p2')
   expect(x.q.queryByRole('alert')).toBeNull();expect(x.q.getByText(x.t.saved)).toBeTruthy()
   expect(x.methods()).toEqual(['GET','GET','PATCH'])
 })
 it(language+' reports a genuine fresh GET failure without undoing confirmed priority',async()=>{
   const x=await open(language,[failure,()=>json(get('p4'))],[()=>json(ack())])
   await x.choose('p2');await x.refresh()
   expect(x.priority().value).toBe('p2');expect(x.q.getByText(x.t.saved)).toBeTruthy()
   expect(x.q.getByRole('alert').textContent).toContain(x.t.stale)
   await x.refresh();expect(x.priority().value).toBe('p4');expect(x.q.queryByRole('alert')).toBeNull()
   expect(x.q.queryByText(x.t.saved)).toBeNull();expect(x.methods()).toEqual(['GET','PATCH','GET','GET'])
 })
 for(const [label,writeReply] of [['missing ACK',()=>json({})],['409',conflict]] as const){
   it(language+' does not turn '+label+' into Saved and still accepts reads',async()=>{
     const old=deferred()
     const x=await open(language,[()=>old.promise,()=>json(get('p2'))],[writeReply])
     await x.refresh();await x.choose('p2')
     expect(x.priority().value).toBe('p3');expect(x.listPriority().value).toBe('p3')
     expect(x.q.getByRole('alert').textContent).toContain(x.t.unconfirmed)
     await old.finish(json(get('p4')))
     // No valid ACK: don't discard a real current read, or claim the requested edit succeeded.
     expect(x.priority().value).toBe('p4')
     expect(x.q.getByRole('alert').textContent).toContain(x.t.unconfirmed)
     expect(x.q.queryByText(x.t.saved)).toBeNull()
     await x.refresh();expect(x.priority().value).toBe('p2');expect(x.q.queryByRole('alert')).toBeNull()
     expect(x.q.queryByText(x.t.saved)).toBeNull();expect(x.methods()).toEqual(['GET','GET','PATCH','GET'])
   })
 }
 it(language+' allows GET completed during pending PATCH without falsely announcing success',async()=>{
   const old=deferred(),write=deferred()
   const x=await open(language,[()=>old.promise],[()=>write.promise])
   await x.refresh();await x.choose('p2')
   await old.finish(json(get('p4')))
   expect(x.priority().value).toBe('p4');expect(x.q.getByText(x.t.saving)).toBeTruthy()
   expect(x.q.queryByText(x.t.saved)).toBeNull();expect(x.priority().disabled).toBe(true)
   await write.finish(json(ack()))
   expect(x.priority().value).toBe('p2');expect(x.q.getByText(x.t.saved)).toBeTruthy()
   expect(x.priority().disabled).toBe(false);expect(x.methods()).toEqual(['GET','GET','PATCH'])
 })
 it(language+' rejects wrong case ID in a fresh GET instead of replacing confirmed detail',async()=>{
   const x=await open(language,[()=>json(get('p4',otherId)),()=>json(get('p1'))],[()=>json(ack())])
   await x.choose('p2');await x.refresh()
   expect(x.priority().value).toBe('p2')
   expect(x.q.getByRole('alert').textContent).toContain(x.t.stale)
   await x.refresh();expect(x.priority().value).toBe('p1');expect(x.q.queryByRole('alert')).toBeNull()
 })
}

// Directly rerender the same drawer instance: identity changes must invalidate
// both the read generation and an old write owner, even A -> B -> A.
const props={canMutate:true,isAdmin:false,actorId:actor.id,assignees:[assignee],close:()=>{},setError:()=>{}}
const drawer=(caseId:string,onPrioritySaved=vi.fn())=><CaseDetail caseRow={get('p3',caseId)} {...props} onPrioritySaved={onPrioritySaved}/>
const priority=()=>screen.getByRole('combobox',{name:/Case priority|Vaka önceliği/}) as HTMLSelectElement
const refresh=async()=>{await act(async()=>fireEvent.click(screen.getByRole('button',{name:/Refresh response progress|Müdahale durumunu yenile/})))}
const choose=async(p:string)=>{await act(async()=>fireEvent.change(priority(),{target:{value:p}}))}
for(const [label,reply] of [['success',()=>json(get('p3'))],['error',failure]] as const){
 it('does not commit old case GET '+label+' after case ID changes',async()=>{
   const old=deferred()
   const net=stub([()=>json(get()),()=>old.promise,()=>json(get('p4',otherId))],[])
   const view=render(drawer(id));await screen.findByRole('combobox',{name:/Case priority|Vaka önceliği/})
   await refresh();view.rerender(drawer(otherId))
   await screen.findByRole('heading',{name:'Other synthetic case'})
   await waitFor(()=>expect(priority().value).toBe('p4'))
   await old.finish(reply())
   expect(priority().value).toBe('p4');expect(screen.queryByRole('alert')).toBeNull()
   expect(screen.getByRole('heading',{name:'Other synthetic case'})).toBeTruthy()
   expect(net.calls.map(c=>c.id)).toEqual([id,id,otherId])
 })
}
it('ignores old A request even when the same ID is reopened in the same mounted instance',async()=>{
 const old=deferred();stub([()=>json(get()),()=>old.promise,()=>json(get('p4',otherId)),()=>json(get('p1'))],[])
 const view=render(drawer(id));await screen.findByRole('combobox',{name:/Case priority|Vaka önceliği/})
 await refresh();view.rerender(drawer(otherId));await waitFor(()=>expect(priority().value).toBe('p4'))
 view.rerender(drawer(id));await waitFor(()=>expect(priority().value).toBe('p1'))
 await old.finish(json(get()))
 expect(priority().value).toBe('p1')
})
it('old case PATCH cannot commit callback, feedback or busy state to a new case',async()=>{
 const old=deferred(),current=deferred(),callback=vi.fn()
 const net=stub([()=>json(get()),()=>json(get('p4',otherId))],[()=>old.promise,()=>current.promise])
 const view=render(drawer(id,callback));await screen.findByRole('combobox',{name:/Case priority|Vaka önceliği/})
 await choose('p2');view.rerender(drawer(otherId,callback));await screen.findByRole('heading',{name:'Other synthetic case'})
 await waitFor(()=>expect(priority().value).toBe('p4'));expect(priority().disabled).toBe(false)
 await choose('p1');expect(priority().disabled).toBe(true)
 await old.finish(json(ack()))
 expect(callback).not.toHaveBeenCalled();expect(priority().value).toBe('p4');expect(priority().disabled).toBe(true)
 await current.finish(json(ack('p1',otherId)))
 expect(priority().value).toBe('p1');expect(priority().disabled).toBe(false)
 expect(callback).toHaveBeenCalledExactlyOnceWith(otherId,'p1',fixture.ack.updated_at)
 expect(net.methods()).toEqual(['GET','PATCH','GET','PATCH'])
})
it('unmounted priority PATCH cannot call the list acknowledgement callback',async()=>{
 const old=deferred(),callback=vi.fn()
 stub([()=>json(get())],[()=>old.promise])
 const view=render(drawer(id,callback));await screen.findByRole('combobox',{name:/Case priority|Vaka önceliği/})
 await choose('p2');view.unmount();await old.finish(json(ack()))
 expect(callback).not.toHaveBeenCalled()
})
