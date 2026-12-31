import {act,cleanup,fireEvent,render,screen} from '@testing-library/react'
import {afterEach,expect,it,vi} from 'vitest'
import Notifications from './Notifications'

const deferred=()=>{let resolve!:(rows:unknown)=>void;const promise=new Promise<unknown>(r=>{resolve=r});return {promise,resolve}}
const channel=(name:string)=>({id:'abc',kind:'slack',enabled:true,name,min_severity:'high',sent:0,pending:0,failed:0})
const mount=(apiRequest:(path:string,init?:RequestInit)=>Promise<any>)=>render(<Notifications apiRequest={apiRequest} language="en" user={{roles:['administrator']}} setError={vi.fn()}/>)
afterEach(()=>{cleanup();vi.useRealTimers();vi.restoreAllMocks()})

it('bounds a slow poll, skips overlap and stops while hidden',async()=>{
 vi.useFakeTimers()
 let hidden=false;vi.spyOn(document,'hidden','get').mockImplementation(()=>hidden)
 const api=vi.fn((_path:string,init?:RequestInit)=>new Promise((_,reject)=>init?.signal?.addEventListener('abort',()=>reject(init.signal!.reason),{once:true})))
 mount(api)
 expect(api).toHaveBeenCalledTimes(1)
 await act(async()=>{await vi.advanceTimersByTimeAsync(12_001)})
 expect(api.mock.calls[0][1]?.signal?.aborted).toBe(true)
 screen.getByText('Channels unavailable. Retry.')
 hidden=true
 await act(async()=>{await vi.advanceTimersByTimeAsync(48_000)})
 expect(api).toHaveBeenCalledTimes(1)
 hidden=false
 await act(async()=>{document.dispatchEvent(new Event('visibilitychange'))})
 expect(api).toHaveBeenCalledTimes(2)
})

it('supersedes the old GET on manual refresh and aborts the active GET on unmount',async()=>{
 const old=deferred(),fresh=deferred(),third=deferred()
 const api=vi.fn((_path:string,_init?:RequestInit)=>old.promise).mockImplementationOnce(()=>old.promise).mockImplementationOnce(()=>fresh.promise).mockImplementationOnce(()=>third.promise)
 const view=mount(api)
 fireEvent.click(screen.getByRole('button',{name:'Refresh'}))
 expect(api.mock.calls[0][1]?.signal?.aborted).toBe(true)
 await act(async()=>{fresh.resolve([channel('Fresh')])})
 await act(async()=>{old.resolve([channel('Old')])})
 screen.getByText('Fresh');expect(screen.queryByText('Old')).toBeNull()
 fireEvent.click(screen.getByRole('button',{name:'Refresh'}))
 view.unmount()
 expect(api.mock.calls[2][1]?.signal?.aborted).toBe(true)
 await act(async()=>{third.resolve([])})
})

it('does not start an interval GET while a recent manual GET is pending',async()=>{
 vi.useFakeTimers()
 const pending=deferred()
 const api=vi.fn((_path:string,_init?:RequestInit)=>Promise.resolve([]) as Promise<unknown>).mockImplementationOnce(()=>Promise.resolve([channel('Initial')])).mockImplementationOnce(()=>pending.promise)
 mount(api)
 await act(async()=>{await vi.advanceTimersByTimeAsync(14_000)})
 fireEvent.click(screen.getByRole('button',{name:'Refresh'}))
 expect(api).toHaveBeenCalledTimes(2)
 await act(async()=>{await vi.advanceTimersByTimeAsync(1_000)})
 expect(api).toHaveBeenCalledTimes(2)
 await act(async()=>{pending.resolve([channel('Updated')])})
 screen.getByText('Updated')
 await act(async()=>{await vi.advanceTimersByTimeAsync(15_000)})
 expect(api).toHaveBeenCalledTimes(3)
})

it.each([
 ['en','Previous successful send recorded','Delivering'],
 ['tr','\u00d6nceki ba\u015far\u0131l\u0131 g\u00f6nderim kaydedildi','G\u00f6nderiyor'],
] as const)('labels a past successful send without implying current delivery (%s)',async(language,label,oldLabel)=>{
 const api=vi.fn(async(path:string,init?:RequestInit)=>{
   if(path!=='/notification-channels'||(init?.method??'GET')!=='GET'||init?.body!=null)throw Error('Unexpected mock request')
   return [{...channel('Synthetic past channel'),last_success_at:'2026-01-01T12:00:00Z',last_error:null,sent:1}]
 })
 render(<Notifications apiRequest={api} language={language} user={{roles:['auditor']}} setError={vi.fn()}/>)
 expect(await screen.findByText(label,{exact:true})).toBeTruthy()
 expect(screen.queryByText(oldLabel,{exact:true})).toBeNull()
 expect(api.mock.calls.map(([path,init])=>[path,init?.method??'GET',init?.body])).toEqual([['/notification-channels','GET',undefined]])
})

it.each([
 ['en',{sent:3},'Send history exists. Last success time unknown.','Not tested yet'],
 ['tr',{sent:3},'Gönderim kaydı mevcut. Son başarı zamanı bilinmiyor.','Henüz denenmedi'],
 ['en',{failed:2},'Last delivery outcome unknown.','Not tested yet'],
 ['tr',{failed:2},'Son gönderim sonucu bilinmiyor.','Henüz denenmedi'],
 ['en',{sent:undefined},'Delivery history could not be verified.','Not tested yet'],
 ['tr',{sent:undefined},'Gönderim geçmişi doğrulanamadı.','Henüz denenmedi'],
] as const)('distinguishes incomplete channel delivery history in %s (%j)',async(language,counts,label,oldLabel)=>{
 const api=vi.fn(async(path:string,init?:RequestInit)=>{
   if(path!=='/notification-channels'||(init?.method??'GET')!=='GET'||init?.body!=null)throw Error('Unexpected mock request')
   return [{...channel('Synthetic history channel'),...counts,last_success_at:null,last_error:null}]
 })
 render(<Notifications apiRequest={api} language={language} user={{roles:['auditor']}} setError={vi.fn()}/>)
 expect(await screen.findByText(label,{exact:true})).toBeTruthy()
 expect(screen.queryByText(oldLabel,{exact:true})).toBeNull()
 expect(api.mock.calls.map(([path,init])=>[path,init?.method??'GET',init?.body])).toEqual([['/notification-channels','GET',undefined]])
})
