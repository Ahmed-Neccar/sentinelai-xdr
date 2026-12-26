import {afterEach,expect,it,vi} from 'vitest'
import {cleanup,fireEvent,render,screen,waitFor} from '@testing-library/react'
import Notifications from './Notifications'
import {Welcome} from './Welcome'

afterEach(()=>{cleanup();vi.restoreAllMocks()})

it('keeps keyboard focus during the tour even when storage is blocked',()=>{
 vi.spyOn(Storage.prototype,'getItem').mockImplementation(()=>{throw Error()})
 vi.spyOn(Storage.prototype,'setItem').mockImplementation(()=>{throw Error()})
 render(<Welcome storage="restricted" tr/>)
 screen.getByText(/Yerel depolama.*Kullanılamıyor/)
 fireEvent.click(screen.getByText('İleri'))
 expect(document.activeElement).toBe(screen.getByRole('heading',{level:2}))
 fireEvent.click(screen.getByText('Atla'))
 expect(document.activeElement).toBe(screen.getByRole('button'))
})

it.each(['en','tr'] as const)('separates channel totals from a queued test in %s',async language=>{
 const channel={id:'abc',kind:'slack',enabled:true,name:'Training',min_severity:'high',sent:0,pending:0,failed:0}
 const api=vi.fn(async (_path:string,init?:RequestInit)=>{
   if(init?.method==='POST')return {channel_id:'abc',status:'queued'}
   return [{...channel,last_success_at:'2026-01-01T10:00Z'}]
 })
 const confirm=vi.spyOn(window,'confirm').mockReturnValue(false)
 const view=(role:string)=><Notifications apiRequest={api} language={language} user={{roles:[role]}} setError={vi.fn()}/>
 const {rerender}=render(view('analyst'))
 await screen.findByText('Training')
 expect(screen.queryByRole('button',{name:/send test|deneme gönder/i})).toBeNull()
 rerender(view('administrator'))
 const send=screen.getByRole('button',{name:/send test|deneme gönder/i})
 fireEvent.click(send)
 expect(api.mock.calls.every(([,init])=>!init)).toBe(true)
 confirm.mockReturnValue(true)
 fireEvent.click(send)
 await waitFor(()=>expect(screen.getByRole('status').textContent).toMatch(/cannot confirm|doğrulanamaz/))
 expect(api).toHaveBeenCalledWith('/notification-channels/abc/test',{method:'POST'})
})

it('separates unavailable providers, stale channel data and empty configuration',async()=>{
 const api=vi.fn().mockRejectedValueOnce(Error('internal')).mockResolvedValueOnce([
  {id:'abc',kind:'telegram',enabled:true,name:'Sandbox',min_severity:'high',sent:2,pending:1,failed:0}
 ]).mockRejectedValueOnce(Error('internal')).mockResolvedValue([])
 render(<Notifications apiRequest={api} language="en" user={{roles:['administrator']}} setError={vi.fn()}/>)
 await screen.findByText('Channels unavailable. Retry.')
 expect(screen.queryByText('No notification channels configured yet.')).toBeNull()
 expect(screen.getAllByText('Unsupported by this API version')).toHaveLength(2)
 const refresh=()=>fireEvent.click(screen.getByRole('button',{name:'Refresh'}))
 refresh()
 await screen.findByText('Sandbox')
 screen.getByText('1 / 1 enabled')
 refresh()
 await screen.findByText(/previous channel snapshot/)
 expect((screen.getByRole('button',{name:'Send test'}) as HTMLButtonElement).disabled).toBe(true)
 refresh()
 await screen.findByText('No notification channels configured yet.')
 expect(api.mock.calls.every(args=>args.length===1)).toBe(true)
})
