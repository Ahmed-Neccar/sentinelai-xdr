import {act,cleanup,fireEvent,render,screen} from '@testing-library/react'
import {afterEach,expect,it,vi} from 'vitest'
import LicensePanel from './LicensePanel'

afterEach(cleanup)

const base={plan:'Starter',devices:4,seats:5,enforced:true,revision:7,read:true,write:true,phase:'trial'}
const expiry='2038-01-19T03:14:08Z'
const field=(label:string)=>screen.getByText(label,{selector:'dt'}).nextElementSibling?.textContent
async function show(tr:boolean,...replies:unknown[]){
 const request=vi.fn(async(path:string,init?:RequestInit)=>{
  if(path!=='/commercial/license'||(init?.method??'GET')!=='GET'||init?.body!=null||!replies.length)
   throw Error('Unexpected mock request')
  return replies.shift()
 })
 await act(async()=>{render(<LicensePanel tr={tr} roles={['administrator']} request={request}/>)})
 return (count:number)=>{
  expect(request).toHaveBeenCalledTimes(count)
  for(const [path,init] of request.mock.calls){
   expect([path,init?.method??'GET',init?.body]).toEqual(['/commercial/license','GET',undefined])
  }
 }
}

for(const tr of [false,true]){
 const language=tr?'tr-TR':'en-US'
 const label=tr?'Bitiş':'Expires'
 const format=(iso:string)=>new Date(iso).toLocaleString(language,{dateStyle:'medium',timeStyle:'long'})
 const unavailable=tr?'Lisans durumu alınamadı. Tekrar denemeden önce yenileyip doğrulayın.':'License status unavailable. Refresh to verify before retrying.'

 it.each([
  ['trial','Trial','Deneme',true],['paid','Paid','Ücretli',false],
  ['grace','Grace period','Ek süre',true],['expired','Expired','Süresi doldu',false],
 ] as const)(language+' displays Unix seconds and retains the supplied %s decisions',async(phase,en,tu,write)=>{
  const data=Object.freeze({...base,phase,write,expires_at:2147483648})
  const check=await show(tr,data)
  expect(screen.getByRole('status').textContent).toBe('')
  expect(field(label)).toBe(format(expiry))
  expect(field(tr?'Lisans durumu':'License status')).toBe(tr?tu:en)
  expect(field(tr?'Paket':'Plan')).toBe('Demo/Free')
  expect(field(tr?'Etkin cihaz / kapasite':'Active devices / seats')).toBe('4 / 5')
  expect(field(tr?'Sürüm':'Revision')).toBe('7')
  expect(field(tr?'Denetim etkin':'Enforced')).toBe(tr?'Evet':'Yes')
  expect(field(tr?'Okuma':'Read')).toBe(tr?'Evet':'Yes')
  expect(field(tr?'Veri alımı':'Ingestion')).toBe(write?(tr?'Evet':'Yes'):(tr?'Hayır':'No'))
  check(1)
 })
 it.each([['Starter',null,'Demo/Free','—'],['Professional',25,'Pro','25'],['Enterprise',null,'Enterprise',tr?'Sınırsız':'Unlimited'],['Enterprise',12,'Enterprise','12']] as const)(language+' preserves explicit allocation for %s (%s)',async(plan,seats,label,capacity)=>{
  const check=await show(tr,{...base,plan,seats,phase:'paid',expires_at:null})
  expect(field(tr?'Paket':'Plan')).toBe(label)
  expect(field(tr?'Etkin cihaz / kapasite':'Active devices / seats')).toBe('4 / '+capacity)
  check(1)
 })
 it(language+' shows an em dash for a confirmed null expiry',async()=>{
  const check=await show(tr,{...base,phase:'inactive',plan:null,seats:null,revision:0,write:false,expires_at:null})
  expect(field(label)).toBe('—')
  expect(field(tr?'Lisans durumu':'License status')).toBe(tr?'Etkin değil':'Inactive')
  check(1)
 })
 it.each([expiry,'2038-01-19T06:14:08+03:00'])(language+' preserves a legacy ISO instant %s',async expires_at=>{
  const check=await show(tr,{...base,expires_at})
  expect(field(label)).toBe(format(expiry))
  check(1)
 })
 it.each([0,-1,1.5,8640000000001,Number.MAX_SAFE_INTEGER,NaN,Infinity,'','1704067200','invalid','2026-02-30T12:00:00Z','2026-01-01T00:00:00+25:00',true,{},undefined])(
  language+' reports an invalid expiry %s without a misleading date',async expires_at=>{
   const check=await show(tr,{...base,expires_at})
   expect(screen.getByRole('status').textContent).toBe(unavailable)
   expect(screen.queryByText(label,{selector:'dt'})).toBeNull()
   expect(screen.queryByRole('button',{name:'CSV'})).toBeNull()
   check(1)
  })
 it(language+' cannot use a valid expiry to bypass the existing field checks',async()=>{
  const check=await show(tr,{...base,write:'false',expires_at:2147483648})
  expect(screen.getByRole('status').textContent).toBe(unavailable)
  expect(screen.queryByText(label,{selector:'dt'})).toBeNull()
  check(1)
 })
 it(language+' recovers from an out-of-range expiry by refreshing the same GET',async()=>{
  const check=await show(tr,{...base,expires_at:8640000000001},{...base,expires_at:1704067200})
  expect(screen.getByRole('status').textContent).toBe(unavailable)
  await act(async()=>{fireEvent.click(screen.getByRole('button',{name:tr?'Lisansı yenile':'Refresh license'}))})
  expect(screen.getByRole('status').textContent).toBe('')
  expect(field(label)).toBe(format('2024-01-01T00:00:00Z'))
  check(2)
 })
}

for(const tr of [false,true]){
 it.each([['paid'],['trial']] as const)((tr?'tr':'en')+' rejects array phase %j in display-only GET',async phase=>{
  const check=await show(tr,{...base,phase:[phase],expires_at:2147483648})
  expect(screen.getByRole('status').textContent).toBe(tr?'Lisans durumu alınamadı. Tekrar denemeden önce yenileyip doğrulayın.':'License status unavailable. Refresh to verify before retrying.')
  expect(screen.queryByText(tr?'Lisans durumu':'License status',{selector:'dt'})).toBeNull()
  check(1)
 })
}
