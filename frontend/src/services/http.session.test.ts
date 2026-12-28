import {afterEach, expect, it, vi} from 'vitest'
import {api, download, getAccessToken, setAccessToken, setSessionLostHandler} from './http'

const deferred=()=>{let resolve!:(r:Response)=>void;const promise=new Promise<Response>(r=>{resolve=r});return {promise,resolve}}
const unauthorized=()=>Response.json({error:{message:'Unauthorized'}},{status:401})
const ok=()=>Response.json({ok:true})
const renewed=(token:string)=>Response.json({access_token:token})
afterEach(()=>{setAccessToken('');setSessionLostHandler(()=>{});vi.unstubAllGlobals()})

it('does not restore an old access token or retry a request when sign-out occurs during renewal',async()=>{
  setAccessToken('session-A')
  const renewal=deferred()
  const fetcher=vi.fn((url:string)=>{
    if(url.endsWith('/auth/refresh'))return renewal.promise
    return Promise.resolve(unauthorized())
  })
  vi.stubGlobal('fetch',fetcher)
  const request=api('/cases').catch(e=>e)
  await vi.waitFor(()=>expect(fetcher.mock.calls.some(([url])=>url.endsWith('/auth/refresh'))).toBe(true))
  setAccessToken('')
  renewal.resolve(renewed('session-A-renewed'))
  expect(await request).toBeInstanceOf(Error)
  expect(getAccessToken()).toBe('')
  expect(fetcher.mock.calls.filter(([url])=>url.endsWith('/cases'))).toHaveLength(1)
})

it('does not renew or report session loss for a request from a replaced account',async()=>{
  setAccessToken('session-A')
  const old=deferred()
  const sessionLost=vi.fn()
  setSessionLostHandler(sessionLost)
  const fetcher=vi.fn((url:string)=>url.endsWith('/auth/refresh')?Promise.resolve(unauthorized()):old.promise)
  vi.stubGlobal('fetch',fetcher)
  const request=api('/cases').catch(e=>e)
  setAccessToken('session-B')
  old.resolve(unauthorized())
  expect(await request).toBeInstanceOf(Error)
  expect(getAccessToken()).toBe('session-B')
  expect(fetcher.mock.calls.filter(([url])=>url.endsWith('/auth/refresh'))).toHaveLength(0)
  expect(sessionLost).not.toHaveBeenCalled()
})

it('coalesces simultaneous 401 renewals in the same session and retries each once',async()=>{
  setAccessToken('session-A')
  const renewal=deferred()
  const fetcher=vi.fn((url:string,init?:RequestInit)=>{
    if(url.endsWith('/auth/refresh'))return renewal.promise.then(r=>r.clone())
    const token=new Headers(init?.headers).get('Authorization')
    return Promise.resolve(token==='Bearer session-A-renewed'?ok():unauthorized())
  })
  vi.stubGlobal('fetch',fetcher)
  const first=api('/cases')
  const second=api('/events')
  await vi.waitFor(()=>expect(fetcher.mock.calls.some(([url])=>url.endsWith('/auth/refresh'))).toBe(true))
  renewal.resolve(renewed('session-A-renewed'))
  await expect(Promise.all([first,second])).resolves.toEqual([{ok:true},{ok:true}])
  expect(fetcher.mock.calls.filter(([url])=>url.endsWith('/auth/refresh'))).toHaveLength(1)
  expect(fetcher.mock.calls.filter(([url])=>url.endsWith('/cases'))).toHaveLength(2)
  expect(fetcher.mock.calls.filter(([url])=>url.endsWith('/events'))).toHaveLength(2)
})

it('never silently renews from an already signed-out state',async()=>{
  setAccessToken('')
  const fetcher=vi.fn(()=>Promise.resolve(unauthorized()))
  vi.stubGlobal('fetch',fetcher)
  await expect(api('/cases')).rejects.toBeInstanceOf(Error)
  expect(fetcher).toHaveBeenCalledTimes(1)
})

it('discards a completed old account response after identity has changed',async()=>{
  setAccessToken('session-A')
  const stale=deferred()
  vi.stubGlobal('fetch',vi.fn(()=>stale.promise))
  const request=api('/cases')
  setAccessToken('session-B')
  stale.resolve(Response.json({fixture:'old account'}))
  await expect(request).rejects.toBeInstanceOf(Error)
  expect(getAccessToken()).toBe('session-B')
})

it('does not turn an explicit sign-out failure into another renewal request',async()=>{
  setAccessToken('session-A')
  const fetcher=vi.fn(()=>Promise.resolve(unauthorized()))
  vi.stubGlobal('fetch',fetcher)
  await expect(api('/auth/logout',{method:'POST'})).rejects.toBeInstanceOf(Error)
  expect(fetcher).toHaveBeenCalledTimes(1)
})

it('coalesces failed renewals and clears the current token once',async()=>{
  setAccessToken('session-A')
  const loss=vi.fn()
  setSessionLostHandler(loss)
  const renewal=deferred()
  const fetcher=vi.fn((url:string)=>url.endsWith('/auth/refresh')?renewal.promise.then(r=>r.clone()):Promise.resolve(unauthorized()))
  vi.stubGlobal('fetch',fetcher)
  const first=api('/cases').catch(e=>e)
  const second=api('/events').catch(e=>e)
  await vi.waitFor(()=>expect(fetcher.mock.calls.some(([url])=>url.endsWith('/auth/refresh'))).toBe(true))
  renewal.resolve(Response.json({access_token:null}))
  expect(await first).toBeInstanceOf(Error)
  expect(await second).toBeInstanceOf(Error)
  expect(getAccessToken()).toBe('')
  expect(loss).toHaveBeenCalledTimes(1)
  expect(fetcher.mock.calls.filter(([url])=>url.endsWith('/auth/refresh'))).toHaveLength(1)
})

it('does not deliver a late file from the previous session',async()=>{
  setAccessToken('session-A')
  const stale=deferred()
  vi.stubGlobal('fetch',vi.fn(()=>stale.promise))
  const file=download('/audit/export')
  setAccessToken('session-B')
  stale.resolve(new Response('synthetic old account data'))
  await expect(file).rejects.toBeInstanceOf(Error)
  expect(getAccessToken()).toBe('session-B')
})

it('does not retry an aborted caller following a shared successful renewal',async()=>{
  setAccessToken('session-A')
  const renewal=deferred()
  const ctrl=new AbortController()
  const fetcher=vi.fn((url:string)=>url.endsWith('/auth/refresh')?renewal.promise:Promise.resolve(unauthorized()))
  vi.stubGlobal('fetch',fetcher)
  const req=api('/cases',{signal:ctrl.signal}).catch(e=>e)
  await vi.waitFor(()=>expect(fetcher.mock.calls.some(([url])=>url.endsWith('/auth/refresh'))).toBe(true))
  ctrl.abort()
  renewal.resolve(renewed('session-A-renewed'))
  expect(await req).toBeInstanceOf(Error)
  expect(fetcher.mock.calls.filter(([url])=>url.endsWith('/cases'))).toHaveLength(1)
  await vi.waitFor(()=>expect(getAccessToken()).toBe('session-A-renewed'))
})

it('rejects an aborted caller immediately without cancelling the other shared waiter',async()=>{
  setAccessToken('session-A')
  const renewal=deferred()
  const ctrl=new AbortController()
  const fetcher=vi.fn((url:string,init?:RequestInit)=>{
    if(url.endsWith('/auth/refresh'))return renewal.promise
    return Promise.resolve(new Headers(init?.headers).get('Authorization')==='Bearer session-A-renewed'?ok():unauthorized())
  })
  vi.stubGlobal('fetch',fetcher)
  let aborted=false
  const first=api('/cases',{signal:ctrl.signal}).catch(()=>{aborted=true})
  const second=api('/events')
  await vi.waitFor(()=>expect(fetcher.mock.calls.filter(([url])=>url.endsWith('/auth/refresh'))).toHaveLength(1))
  ctrl.abort()
  try { await vi.waitFor(()=>expect(aborted).toBe(true),{timeout:200}) }
  finally { renewal.resolve(renewed('session-A-renewed')); await Promise.all([first,second]) }
  expect(fetcher.mock.calls.filter(([url])=>url.endsWith('/cases'))).toHaveLength(1)
  expect(fetcher.mock.calls.filter(([url])=>url.endsWith('/events'))).toHaveLength(2)
})

it('bounds a stalled shared renewal and permits a later valid retry',async()=>{
  vi.useFakeTimers()
  try {
    setAccessToken('session-A')
    const loss=vi.fn();setSessionLostHandler(loss)
    let renewalCount=0
    const fetcher=vi.fn((url:string,init?:RequestInit)=>{
      if(url.endsWith('/auth/refresh')) {
        renewalCount++
        if(renewalCount>1)return Promise.resolve(renewed('session-A-renewed'))
        return new Promise<Response>((_,reject)=>init?.signal?.addEventListener('abort',()=>reject(init.signal!.reason),{once:true}))
      }
      return Promise.resolve(new Headers(init?.headers).get('Authorization')==='Bearer session-A-renewed'?ok():unauthorized())
    })
    vi.stubGlobal('fetch',fetcher)
    let failures=0
    const a=api('/cases').catch(()=>{failures++})
    const b=api('/events').catch(()=>{failures++})
    await vi.advanceTimersByTimeAsync(12_001)
    expect(failures).toBe(2)
    await Promise.all([a,b])
    expect(loss).not.toHaveBeenCalled()
    expect(getAccessToken()).toBe('session-A')
    await expect(api('/cases')).resolves.toEqual({ok:true})
    expect(renewalCount).toBe(2)
  }finally {vi.useRealTimers()}
})
