import {act,cleanup,fireEvent,render,screen} from '@testing-library/react'
import {afterEach,expect,it,vi} from 'vitest'
import LicensePanel from './LicensePanel'

const initial={phase:'trial',plan:'Starter',devices:2,seats:3,enforced:true,read:true,write:true,revision:4}
const result={...initial,phase:'paid',plan:'Pro',devices:6,seats:5,write:false,revision:17}
const field=(name:string)=>screen.getByText(name,{selector:'dt'}).nextElementSibling?.textContent
afterEach(()=>{cleanup();vi.restoreAllMocks();vi.unstubAllGlobals()})

// Only the injected callback receives the placeholders. Neither field is usable license material.
async function simulate(tr:boolean,reply:unknown){
 const blocked=vi.fn(()=>{throw Error('Unexpected transport')})
 vi.stubGlobal('fetch',blocked)
 vi.stubGlobal('XMLHttpRequest',blocked)
 let resolve!:(value:unknown)=>void
 let reject!:(error:Error)=>void
 const pending=new Promise<unknown>((ok,fail)=>{resolve=ok;reject=fail})
 const request=vi.fn<(path:string,init?:RequestInit)=>Promise<unknown>>()
  .mockResolvedValueOnce({...initial,expires_at:null}).mockReturnValueOnce(pending)
 const confirm=vi.spyOn(window,'confirm').mockReturnValue(false)
 await act(async()=>{render(<LicensePanel tr={tr} roles={['administrator']} request={request}/>)})
 expect(request).toHaveBeenNthCalledWith(1,'/commercial/license',{signal:expect.any(AbortSignal)})
 fireEvent.click(screen.getByText(tr?'İmzalı lisans uygula':'Apply signed license'))
 const body=' [inert UI placeholder] ',signature='!placeholder!'
 fireEvent.change(screen.getByLabelText(/JSON/),{target:{value:body}})
 fireEvent.change(screen.getByLabelText(/base64/),{target:{value:signature}})
 const submit=screen.getByRole('button',{name:tr?'Uygula':'Apply'}) as HTMLButtonElement
 fireEvent.click(submit)
 expect(request).toHaveBeenCalledTimes(1)
 confirm.mockReturnValue(true)
 fireEvent.click(submit)
 expect(confirm).toHaveBeenCalledTimes(2)
 expect(request).toHaveBeenNthCalledWith(2,'/commercial/license',{method:'POST',body:JSON.stringify({body,signature})})
 expect(submit.disabled).toBe(true)
 expect(screen.getByRole('status').textContent).toBe(tr?'Lütfen bekleyin…':'Please wait…')
 expect(field(tr?'Sürüm':'Revision')).toBe('4')
 await act(async()=>{if(reply instanceof Error)reject(reply);else resolve(reply)})
 expect(request).toHaveBeenCalledTimes(2)
 expect(blocked).not.toHaveBeenCalled()
}

for(const tr of [false,true]){
 const locale=tr?'tr-TR':'en-US'
 const revision=tr?'Sürüm':'Revision'
 it.each([
  [2147483648,'2038-01-19T03:14:08Z'],
  [1704067200,'2024-01-01T00:00:00Z'],
  [null,null],
  ['2023-12-31T19:00:00-05:00','2024-01-01T00:00:00Z'],
 ] as const)(locale+' shows the returned status, revision and expiry for %s',async(expires_at,iso)=>{
  await simulate(tr,Object.freeze({...result,expires_at}))
  expect(screen.getByRole('status').textContent).toBe(tr?'Lisans uygulandı.':'License applied.')
  const expected=iso?new Intl.DateTimeFormat(locale,{dateStyle:'medium',timeStyle:'long'}).format(new Date(iso)):'—'
  expect(field(tr?'Bitiş':'Expires')).toBe(expected)
  expect(field(revision)).toBe('17')
  expect(field(tr?'Lisans durumu':'License status')).toBe(tr?'Ücretli':'Paid')
  expect(field(tr?'Paket':'Plan')).toBe('Pro')
  expect(field(tr?'Etkin cihaz / kapasite':'Active devices / seats')).toBe('6 / 5')
  expect(field(tr?'Veri alımı':'Ingestion')).toBe(tr?'Hayır':'No')
  expect((screen.getByLabelText(/JSON/) as HTMLTextAreaElement).value).toBe('')
 })

 it.each([
  ['rejection',new Error('mock failure')],
  ['absent response',null],
  ['missing expiry',result],
  ['invalid decision',{...result,expires_at:2147483648,write:'false'}],
  ['overflow',{...result,expires_at:8640000000001}],
  ['invalid calendar day',{...result,expires_at:'2026-02-30T12:00:00Z'}],
 ] as const)(locale+' asks for verification without claiming success after %s',async(_,reply)=>{
  await simulate(tr,reply)
  expect(screen.getByRole('status').textContent).toBe(tr
   ?'Lisans durumu alınamadı. Tekrar denemeden önce yenileyip doğrulayın.'
   :'License status unavailable. Refresh to verify before retrying.')
  expect(screen.queryByText(revision,{selector:'dt'})).toBeNull()
  expect(screen.queryByRole('button',{name:'CSV'})).toBeNull()
  expect((screen.getByRole('button',{name:tr?'Lisansı yenile':'Refresh license'}) as HTMLButtonElement).disabled).toBe(false)
 })
}
