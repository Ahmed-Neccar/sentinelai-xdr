import {act,cleanup,fireEvent,render,screen} from '@testing-library/react'
import {afterEach,expect,it,vi} from 'vitest'
import UploadRetentionSettings from './UploadRetentionSettings'

afterEach(cleanup)
const capped={upload_retention_days:30,effective_upload_retention_days:7,effective_retention_days:7,effective_archive_days:0,retention_cleanup_enabled:true}
const field=(label:string)=>screen.getByText(label,{selector:'dt'}).nextElementSibling?.textContent
for(const language of ['en','tr'] as const){
 const tr=language==='tr'
 const input=tr?'Yapılandırılan kaynak dosya saklama süresi (gün)':'Configured source-file retention (days)'
 const effective=tr?'Etkin kaynak dosya saklama süresi (gün)':'Effective source-file retention (days)'
 const archive=tr?'Etkin arşiv saklama süresi (gün)':'Effective archive retention (days)'
 const hot=tr?'Etkin canlı olay saklama süresi (gün)':'Effective hot-event retention (days)'
 const status=tr?'Temizlik politikası durumu':'Cleanup policy status'
 const unknown=tr?'Etkin saklama süresi bilinmiyor':'Effective retention unknown'
 it(language+' keeps configured days distinct from effective days and retains zero archive',async()=>{
  const mock=vi.fn(async(path:string,init?:RequestInit)=>{
   expect(path).toBe('/settings');expect(init).toBeUndefined();return capped
  })
  await act(async()=>{render(<UploadRetentionSettings language={language} request={mock} setError={vi.fn()}/>)})
  expect((screen.getByLabelText(input) as HTMLInputElement).value).toBe('30')
  expect(field(effective)).toBe('7');expect(field(hot)).toBe('7');expect(field(archive)).toBe('0')
  expect(field(status)).toBe(tr?'Politika temizliğe izin veriyor':'Cleanup allowed by policy')
  expect(mock).toHaveBeenCalledTimes(1)
 })
 it.each([true,false])(language+' distinguishes paused from unknown policy (%s)',async(paused)=>{
  const data=paused?{upload_retention_days:30,effective_upload_retention_days:null,effective_retention_days:null,effective_archive_days:null,retention_cleanup_enabled:false}:{upload_retention_days:30}
  const mock=vi.fn(async(path:string,init?:RequestInit)=>{expect(path).toBe('/settings');expect(init).toBeUndefined();return data})
  await act(async()=>{render(<UploadRetentionSettings language={language} request={mock} setError={vi.fn()}/>)})
  expect(field(effective)).toBe(unknown);expect(field(hot)).toBe(unknown);expect(field(archive)).toBe(unknown)
  expect(field(status)).toBe(paused?(tr?'Temizlik duraklatıldı':'Cleanup paused'):(tr?'Temizlik durumu bilinmiyor':'Cleanup status unknown'))
 })
 it(language+' refreshes effective values only from a successful mocked settings response',async()=>{
  const mock=vi.fn(async(path:string,init?:RequestInit)=>{
   expect(path).toBe('/settings')
   if(!init)return capped
   expect(init.method).toBe('PATCH');expect(JSON.parse(String(init.body))).toEqual({upload_retention_days:5})
   return {...capped,upload_retention_days:5,effective_upload_retention_days:5}
  })
  await act(async()=>{render(<UploadRetentionSettings language={language} request={mock} setError={vi.fn()}/>)})
  fireEvent.change(screen.getByLabelText(input),{target:{value:'5'}})
  expect(field(effective)).toBe('7')
  await act(async()=>{fireEvent.click(screen.getByRole('button',{name:tr?'Saklama süresini kaydet':'Save retention period'}))})
  expect(field(effective)).toBe('5')
  expect(mock).toHaveBeenCalledTimes(2)
 })
}
