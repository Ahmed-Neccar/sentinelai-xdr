import {it,expect,vi,afterEach} from 'vitest'
import {cleanup,render,fireEvent as fire,screen,waitFor} from '@testing-library/react'
import LicensePanel from './LicensePanel'
import Investigation from './features/events/Investigation'
import ResponseLifecycle from './features/cases/ResponseLifecycle'
import {Welcome} from './Welcome'
import {Help} from './Help'
import CloudConnectors from './CloudConnectors'

afterEach(()=>{cleanup();vi.restoreAllMocks();localStorage.clear()})
const data={phase:'trial',plan:'Starter',devices:4,seats:5,enforced:true,revision:1,read:true,write:true,expires_at:null}
const fill=(element:HTMLElement,value:string)=>fire.change(element,{target:{value}})
const click=(text:string)=>fire.click(screen.getByText(text))

it('does not call licensing for analysts and never falls back to lab data on errors',async()=>{
 const request=vi.fn().mockResolvedValueOnce({}).mockResolvedValueOnce(data)
 const view=(role:string)=><LicensePanel roles={[role]} tr request={request}/>
 const {rerender}=render(view('analyst'))
 expect(request).not.toHaveBeenCalled()
 rerender(view('administrator'))
 await screen.findByText(/Lisans durumu alınamadı/)
 expect(screen.queryByText('CSV')).toBeNull()
 click('Lisansı yenile')
 await screen.findByText('Deneme')
 screen.getByText('4 / 5')
})

it.each([true,false])('preserves signed JSON and requires confirmation in %s',async tr=>{
 const request=vi.fn().mockResolvedValueOnce(data).mockResolvedValueOnce({...data,phase:'paid',revision:2})
 const confirm=vi.spyOn(window,'confirm').mockReturnValue(false)
 render(<LicensePanel roles={['administrator']} tr={tr} request={request}/>)
 fire.click(await screen.findByText(tr?'İmzalı lisans uygula':'Apply signed license'))
 const body=' { "demo": true } '
 fill(screen.getByLabelText(/JSON/),body)
 fill(screen.getByLabelText(/base64/),'YWJj')
 const submit=()=>click(tr?'Uygula':'Apply')
 submit()
 expect(request).toHaveBeenCalledTimes(1)
 confirm.mockReturnValue(true)
 submit()
 await screen.findByText(tr?'Ücretli':'Paid')
 expect(request).toHaveBeenLastCalledWith('/commercial/license',{method:'POST',body:JSON.stringify({body,signature:'YWJj'})})
})

it('shows reported accounts in the paged graph, search and keyboard-accessible table',()=>{
 const rows=Array.from({length:1000},(_,id)=>({id,host_id:'lab',event_type:'login',attributes:{username:'actor-'+id}}))
 const inspect=vi.fn()
 render(<Investigation rows={rows} tr={false} inspect={inspect}/>)
 const panel=screen.getByText(/Investigate events/)
 fire.keyDown(panel,{key:'2'})
 expect(screen.getByRole('status').textContent).toContain('1–10 / 1000')
 expect(screen.queryByText('actor-10')).toBeNull()
 fill(screen.getByRole('searchbox'),'actor-999')
 click('actor-999')
 fire.keyDown(panel,{key:'4'})
 screen.getByRole('columnheader',{name:'User'})
 expect(screen.getAllByRole('row')).toHaveLength(2)
 click('login · 999')
 expect(inspect).toHaveBeenCalledWith(rows[999])
})

it.each(['tr','en'] as const)('distinguishes pending removal from cancellation and lift in %s',language=>{
 const view=(enforcement_status:string)=><ResponseLifecycle language={language} action={{target:'lab',sensor_id:'sensor-12',duration_minutes:15,status:'approved',enforcement_status}}/>
 const {rerender}=render(view('removal_pending'))
 screen.getByText(/sensor-12.*15/)
 screen.getByText(/Sensör onayı|Waiting for sensor/)
 rerender(view('cancelled'))
 expect(document.querySelector('.lifecycle-end')?.textContent).toBeTruthy()
 rerender(view('removed'))
 expect(document.querySelector('.lifecycle-end.bad')).toBeNull()
 expect(document.querySelector('.lifecycle-end')?.textContent).toBeTruthy()
})

it('leaves the training example for the case queue only on request',()=>{
 const openCases=vi.fn()
 render(<Welcome tr storage="test" count={1} openCases={openCases}/>)
 for(let i=0;i<3;i++)click('İleri')
 screen.getByText(/Vaka kaydedilmedi/)
 expect(openCases).not.toHaveBeenCalled()
 click('Vaka kuyruğunu aç')
 expect(openCases).toHaveBeenCalledOnce()
})

it('provides captions and a redacted local download in English',()=>{
 render(<Help tr={false} error="never-export@example.test"/>)
 fire.click(screen.getByTitle('Help'))
 expect(document.querySelector('track[default]')?.getAttribute('src')).toBe('/lesson.en.vtt')
 fire.click(screen.getByRole('checkbox'))
 fire.click(screen.getByRole('button',{name:'Prepare download link'}))
 const link=screen.getByRole('link',{name:'Download support package (JSON)'})
 expect(decodeURIComponent(link.getAttribute('href')!)).toContain('[REDACTED]')
 expect(link.getAttribute('href')).not.toContain('never-export')
})

it('preserves multiline GCP credentials without exposing them on review and supports a retry',async()=>{
 const request=vi.fn().mockResolvedValueOnce([]).mockRejectedValueOnce(Error()).mockResolvedValue([])
 render(<CloudConnectors language="en" user={{roles:['administrator']}} setError={vi.fn()} apiRequest={request}/>)
 fill(screen.getByRole('textbox'),'Lab')
 fill(screen.getByRole('combobox'),'gcp_audit')
 click('Continue')
 fill(screen.getByLabelText('Project ID'),'project-lab')
 fill(screen.getByLabelText('Service account email'),'demo@example.test')
 const key='synthetic\nfixture'
 fill(screen.getByLabelText('Private key (PEM)'),key)
 click('Continue')
 expect(document.body.textContent).not.toContain('synthetic\nfixture')
 click('Save connector')
 await screen.findByText(/Could not save/)
 click('Save connector')
 await waitFor(()=>screen.getByText('Source saved.'))
 expect(JSON.parse(request.mock.calls[2][1].body)).toMatchObject({provider:'gcp_audit',credentials:{private_key:key},config:{project_id:'project-lab',client_email:'demo@example.test'}})
})
