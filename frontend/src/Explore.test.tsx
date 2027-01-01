import {it,expect,vi,afterEach} from 'vitest'
import {render,screen,cleanup,fireEvent as f,waitFor} from '@testing-library/react'
import {Explore,Timeline,createExploreSearch} from './Explore'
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
 vi.mocked(api).mockResolvedValue({id:'c',title:'Synthetic case',severity:'low',status:'new',priority:'p1',detections:[]})
 render(<CaseDetail caseRow={{id:'c'}} canMutate isAdmin={false} actorId="a" assignees={[]} close={()=>{}} setError={()=>{}}/>)
 const field=await waitFor(()=>{const el=document.querySelector('.case-note-form textarea');if(!el)throw Error();return el})
 f.change(field,{target:{value:' note '}})
 f.submit(field.closest('form')!)
 await waitFor(()=>expect(api).toHaveBeenCalledWith('/cases/c/comments',{method:'POST',body:'{"body":"note"}'}))
 await waitFor(()=>expect(api).toHaveBeenCalledTimes(3))
})

import DeliveryPolicy from './DeliveryPolicy'
it('validates policy limits and distinguishes assignment from device acknowledgement',async()=>{
 const confirm=vi.spyOn(window,'confirm').mockReturnValue(true)
 const sensor={sensor_id:'registered',status:'active'}
 const reload=vi.fn()
 vi.mocked(api).mockResolvedValueOnce({sensor_id:sensor.sensor_id,batch_size:50,flush_seconds:10})
 try{
  render(<DeliveryPolicy sensor={sensor} tr={false} reload={reload}/>)
  f.click(screen.getByText(/Delivery policy/))
  const change=(label:string,value:string)=>f.change(screen.getByLabelText(label),{target:{value}})
  change('Events per batch','101')
  change('Flush interval (seconds)','10')
  f.click(screen.getByText('Assign policy'))
  expect(confirm).not.toHaveBeenCalled()
  change('Events per batch','50')
  f.click(screen.getByText('Assign policy'))
  await screen.findByText(/Device application unverified/)
  expect(api).toHaveBeenLastCalledWith('/ingest/live/sensors/registered/policy',{method:'PUT',body:JSON.stringify({batch_size:50,flush_seconds:10})})
  expect(reload).toHaveBeenCalledOnce()
 }finally{confirm.mockRestore()}
})

it('shows English source errors and stale data without claiming a successful refresh',async()=>{
 const load=vi.fn().mockResolvedValue({items:[event]})
 render(<Explore tr={false} user={user} load={load}/>)
 f.click(screen.getByText('Global search'))
 f.click(screen.getByText('Load sources'))
 await screen.findByText(/4 results/)
 load.mockRejectedValue(Error())
 f.click(screen.getByText('Load sources'))
 await screen.findByText(/Source failed.*Data may be stale/)
 expect(screen.queryByText(/✓ Loaded/)).toBeNull()
})

function searchHarness(){
 const controller=createExploreSearch()
 const setters={status:vi.fn(),wait:vi.fn(),fail:vi.fn(),update:vi.fn(),stamp:vi.fn(),expire:vi.fn()}
 const clear=()=>Object.values(setters).forEach(spy=>spy.mockClear())
 const start=()=>{
  const pending=Array.from({length:4},()=>{
   let resolve!:(v:any)=>void,reject!:(e:Error)=>void
   const promise=new Promise<any>((yes,no)=>{resolve=yes;reject=no})
   return {promise,resolve,reject}
  })
  let index=0
  const load=vi.fn(()=>pending[index++].promise)
  const done=controller.search(load,[],(_tu,en)=>en,setters)
  expect(load.mock.calls).toHaveLength(4)
  return {done,settle:async(prefix:string,errors:number[]=[])=>{
   pending.forEach((p,i)=>errors.includes(i)?p.reject(Error('source failed')):p.resolve({items:[{id:prefix+i}]}))
   await done
  }}
 }
 const noWrites=()=>Object.values(setters).forEach(spy=>expect(spy).not.toHaveBeenCalled())
 return {controller,setters,clear,start,noWrites}
}
it.each([{errors:[]},{errors:[1]}])('ignores all settled responses after cleanup ($errors)',async({errors})=>{
 const h=searchHarness(), batch=h.start()
 h.controller.invalidate()
 h.clear()
 await batch.settle('old',errors)
 h.noWrites()
})
it('preserves newer rows when an older batch settles last',async()=>{
 const h=searchHarness(),old=h.start(),fresh=h.start()
 await fresh.settle('new')
 expect(h.setters.update).toHaveBeenCalledWith(expect.arrayContaining([expect.objectContaining({id:'new0'})]))
 h.clear()
 await old.settle('old')
 h.noWrites()
})
it('does not clear busy when obsolete failed batch settles before current batch',async()=>{
 const h=searchHarness(),old=h.start(),fresh=h.start()
 expect(h.setters.wait).toHaveBeenLastCalledWith(true)
 h.clear()
 await old.settle('old',[0,1,2,3])
 h.noWrites()
 await fresh.settle('new')
 expect(h.setters.wait).toHaveBeenLastCalledWith(false)
})
it.each([{errors:[],count:4},{errors:[1],count:3}])('commits active search ($count rows)',async({errors,count})=>{
 const h=searchHarness(),batch=h.start()
 await batch.settle('active',errors)
 expect(h.setters.fail).toHaveBeenCalledWith(errors.length>0)
 expect(h.setters.update).toHaveBeenCalledTimes(1)
 expect(h.setters.update.mock.calls[0][0]).toHaveLength(count)
 expect(h.setters.stamp).toHaveBeenCalledTimes(1)
 expect(h.setters.expire).toHaveBeenCalledWith(false)
 expect(h.setters.status).toHaveBeenLastCalledWith(errors.length?'':'Loaded')
 expect(h.setters.wait).toHaveBeenLastCalledWith(false)
})
