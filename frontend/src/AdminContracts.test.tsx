import {it,expect,vi,afterEach} from 'vitest'
import {render,screen,cleanup,fireEvent as f,waitFor} from '@testing-library/react'
import DeliveryPolicy,{BulkPolicy} from './DeliveryPolicy'
import {VersionDraft} from './features/detections/RulePreview'
import {api} from './services/http'
vi.mock('./services/http',()=>({api:vi.fn()}))
afterEach(()=>{cleanup();vi.restoreAllMocks();vi.mocked(api).mockReset()})
const sensor={sensor_id:'alpha',status:'active',identity_verified:true,policy_revision:'r1',delivery_policy:{sensor_id:'alpha',batch_size:8,flush_seconds:8}}
it.each([true,false])('matches assigned fleet and awaits device, tr=%s',async tr=>{
 const reload=vi.fn()
 vi.spyOn(window,'confirm').mockReturnValue(true)
 vi.mocked(api).mockResolvedValueOnce({revision:'r2',sensor_ids:['other']}).mockResolvedValueOnce({revision:'r2',sensor_ids:['alpha']})
 const {rerender}=render(<BulkPolicy sensors={[sensor,{sensor_id:'off',status:'revoked'}]} tr={tr} reload={reload}/>)
 f.click(screen.getByText(/Bulk policy|Toplu politika/))
 expect(screen.queryByText('off')).toBeNull()
 f.click(screen.getByLabelText('alpha'))
 for(const el of screen.getAllByRole('spinbutton'))f.change(el,{target:{value:'8'}})
 const button=screen.getByRole('button')
 f.click(button)
 await screen.findByText(/unverified|doğrulanamadı/)
 expect(reload).not.toHaveBeenCalled()
 f.click(button)
 await waitFor(()=>expect(reload).toHaveBeenCalledOnce())
 expect(api).toHaveBeenCalledWith('/ingest/live/policies/bulk',{method:'PUT',body:JSON.stringify({sensor_ids:['alpha'],batch_size:8,flush_seconds:8})})
 rerender(<DeliveryPolicy sensor={sensor} tr={tr} reload={reload}/>)
 screen.getByText(/Awaiting device|teyidi bekleniyor/)
 rerender(<DeliveryPolicy sensor={{...sensor,policy_applied_at:'2026-01-01T10:00Z'}} now={Date.parse('2026-01-01T10:01Z')} tr={tr} reload={reload}/>)
 screen.getByText(/Device confirmed|Cihaz teyit etti/)
})
it.each([true,false])('saves an inactive version, tr=%s',async tr=>{
 const refresh=vi.fn()
 vi.spyOn(window,'confirm').mockReturnValue(true)
 vi.mocked(api).mockResolvedValueOnce({version:3,current_version:2,spec:{threshold:7},severity:'low'})
 render(<VersionDraft rule={{id:'x',rule_id:'demo',title:'demo',description:'',enabled:true,current_version:2,versions:[]}} tr={tr} locked={false} refresh={refresh}/>)
 f.click(screen.getByText(/New version|Yeni sürüm/))
 const threshold=screen.getByLabelText(/Threshold|Eşik/) as HTMLInputElement
 f.change(threshold,{target:{value:'100001'}})
 expect(threshold.checkValidity()).toBe(false)
 f.change(threshold,{target:{value:'7'}})
 f.click(screen.getByRole('button'))
 await waitFor(()=>expect(refresh).toHaveBeenCalledOnce())
 expect(api).toHaveBeenCalledOnce()
 expect(api).toHaveBeenCalledWith('/rules/x/versions',{method:'POST',body:JSON.stringify({expected_current:2,threshold:7})})
})
