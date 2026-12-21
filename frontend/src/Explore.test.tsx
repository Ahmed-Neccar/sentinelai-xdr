import {it,expect,vi,afterEach} from 'vitest'
import {render,screen,cleanup,fireEvent as f,waitFor} from '@testing-library/react'
import {Explore,Timeline} from './Explore'
import {CaseDetail} from './App'
import {api} from './services/http'
vi.mock('./services/http',async original=>({...await original<object>(),api:vi.fn()}))
afterEach(()=>{cleanup();localStorage.clear()})
const user={id:'a',organization_id:'o',roles:['analyst']}
const event={id:'1',host_id:'h',event_type:'login',event_time:'2026-01-01',attributes:{username:'Ada'},severity:'high'}
it('searches four sources and scopes saved filters',async()=>{
 const load=vi.fn(async(url:string)=>({items:[url.startsWith('/events')?event:{id:2,title:'Ada'}]}))
 render(<Explore user={user} load={load}/>)
 f.click(screen.getByText('Global arama'))
 f.click(screen.getByText('Kaynakları yükle'))
 await screen.findByText(/4 sonuç/)
 expect(load).toHaveBeenCalledTimes(4)
 const change=(key:string,value:string)=>f.change(screen.getByLabelText(key),{target:{value}})
 change('Ara','ada')
 change('host','h')
 change('severity','high')
 screen.getByText(/1 sonuç/)
 change('Sorgu adı','private')
 f.click(screen.getByText('Kaydet'))
 change('Sorgu adı','group')
 f.click(screen.getByLabelText('Ekiple paylaş'))
 f.click(screen.getByText('Kaydet'))
 cleanup()
 render(<Explore user={{...user,id:'b',roles:['viewer']}} load={load}/>)
 expect(screen.queryByText(/private/)).toBeNull()
 f.click(screen.getByText(/group/))
 expect(screen.getByDisplayValue('ada')).toBeTruthy()
 expect((screen.getByLabelText('Ekiple paylaş') as HTMLInputElement).disabled).toBe(true)
 cleanup()
 render(<Explore user={{...user,organization_id:'other'}} load={load}/>)
 expect(screen.queryByText(/group/)).toBeNull()
})
it('orders and opens evidence with a matching accessible relationship row',()=>{
 render(<Timeline events={[{...event,event_time:'2026-02-01',id:'2'},event]}/>)
 f.click(screen.getAllByRole('button')[0])
 screen.getByText(/"id": "1"/)
 f.click(screen.getByText('İlişkiler'))
 screen.getByRole('table',{name:/Cihaz/})
 expect(screen.getAllByRole('cell',{name:'Ada'})).toHaveLength(2)
 expect(document.querySelectorAll('svg path')).toHaveLength(2)
})
it('posts trimmed case notes and reloads',async()=>{
 vi.mocked(api).mockResolvedValue({id:'c',status:'open',priority:'p1',detections:[]})
 render(<CaseDetail caseRow={{id:'c'}} canMutate isAdmin={false} actorId="a" assignees={[]} close={()=>{}} setError={()=>{}}/>)
 const field=await waitFor(()=>{const el=document.querySelector('.case-note-form textarea');if(!el)throw Error();return el})
 f.change(field,{target:{value:' note '}})
 f.submit(field.closest('form')!)
 await waitFor(()=>expect(api).toHaveBeenCalledWith('/cases/c/comments',{method:'POST',body:'{"body":"note"}'}))
 await waitFor(()=>expect(api).toHaveBeenCalledTimes(3))
})
