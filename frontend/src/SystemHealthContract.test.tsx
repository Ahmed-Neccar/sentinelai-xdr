import {act,cleanup,render,screen} from '@testing-library/react'
import {afterEach,expect,it,vi} from 'vitest'
import SystemHealth from './SystemHealth'
afterEach(()=>{cleanup();vi.useRealTimers()})
const now='2026-12-28T12:00:00Z'
const connector={name:'Synthetic cloud',provider:'azure_activity',status:'healthy',healthy:true,enabled:true,last_success_at:'2026-12-28T11:55:00Z',last_error:null}
const snapshot={generated_at:now,sensors:{online:1,silent:[]},connectors:[connector],notifications:{enabled_channels:1,pending:0,failed_24h:0}}
const tick=(ms=0)=>act(async()=>{await vi.advanceTimersByTimeAsync(ms)})
it.each(['en','tr'] as const)('never labels a never-verified connector or empty workspace normal (%s)',async language=>{
 vi.useFakeTimers();let current={...snapshot,connectors:[{...connector,status:'idle',last_success_at:null}]}
 const api=vi.fn(async()=>current);render(<SystemHealth language={language} apiRequest={api}/>);await tick()
 const normal=language==='tr'?'Her şey normal görünüyor.':'Everything reports normally.'
 expect(screen.queryByText(normal)).toBeNull();expect(screen.getByText(language==='tr'?'İlk başarılı yoklama doğrulanmadı.':'No successful poll verified.')).toBeTruthy()
 current={...snapshot,sensors:{online:0,silent:[]},connectors:[],notifications:{enabled_channels:0,pending:0,failed_24h:0}};await tick(30000)
 expect(screen.queryByText(normal)).toBeNull();expect(screen.getByText(language==='tr'?'Bu anlık görüntüde etkin raporlama kaynağı yok.':'No active reporting sources in this snapshot.')).toBeTruthy()
})
it.each([ {...snapshot,notifications:{...snapshot.notifications,failed_24h:-1}}, {...snapshot,connectors:[{...connector,healthy:'false'}]}, {...snapshot,connectors:[{...connector,last_success_at:'not-a-date'}]}, {...snapshot,sensors:{online:'0',silent:[]}} ])('does not accept malformed health snapshot %#',async current=>{
 vi.useFakeTimers();render(<SystemHealth language="en" apiRequest={vi.fn(async()=>current)}/>);await tick()
 expect(screen.getByRole('status').textContent).toContain('System health is unavailable.');expect(screen.queryByText('Everything reports normally.')).toBeNull()
})
it('retains last validated health snapshot after malformed refresh, then recovers',async()=>{
 vi.useFakeTimers();let current:any=snapshot;render(<SystemHealth language="en" apiRequest={vi.fn(async()=>current)}/>);await tick()
 screen.getByText('Everything reports normally.');current={...snapshot,notifications:{...snapshot.notifications,failed_24h:'0'}};await tick(30000)
 expect(screen.getByRole('status').textContent).toContain('last known status');expect(screen.getByText('Synthetic cloud')).toBeTruthy()
 current=snapshot;await tick(30000);screen.getByText('Everything reports normally.')
})
