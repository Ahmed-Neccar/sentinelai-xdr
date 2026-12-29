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
