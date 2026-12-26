import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { Assets, chronological } from './Assets'
import { RulePreview } from './RulePreview'
import { api } from '../../services/http'

vi.mock('../../services/http',()=>({api:vi.fn()}))
afterEach(()=>{cleanup();vi.resetAllMocks();vi.unstubAllGlobals()})

const event={id:'first',event_time:'2026-01-01T10:00:00+03:00',event_type:'auth.success',attributes:{},src_ip:'192.0.2.1',dst_ip:'192.0.2.1'}
it('orders absolute times across offsets, then IDs, with malformed times last',()=>{
  const rows=[{...event,id:'invalid',event_time:'bad'},{...event,id:'later',event_time:'2026-01-01T08:00:00Z'},event,{...event,id:'a'}]
  expect(chronological(rows).map(e=>e.id)).toEqual(['a','first','later','invalid'])
  expect(rows[0].id).toBe('invalid')
})

it('counts each address once per event and filters its timeline',()=>{
  render(<Assets language="tr" events={[event,{...event,id:'other',src_ip:null,dst_ip:null,host_id:'demo'}]}/>)
  const option=screen.getByRole('option',{name:'IP · 192.0.2.1 (1)'}) as HTMLOptionElement
  fireEvent.change(screen.getByRole('combobox'),{target:{value:option.value}})
  expect(screen.getAllByRole('listitem')).toHaveLength(1)
})

const rule={id:'123',rule_id:'demo+1',title:'Demo',description:'Example',current_version:2,enabled:true,
  versions:[{version:1,severity:'low',spec:{count:2}},{version:2,severity:'high',spec:{count:4}}]}
it.each(['tr','en'] as const)('previews historical data without write controls for readers in %s',async language=>{
  vi.stubGlobal('matchMedia',()=>({matches:true}))
  vi.mocked(api).mockResolvedValue({total:17})
  render(<RulePreview rule={rule} language={language} canManage={false} close={vi.fn()} refresh={vi.fn()}/>)
  await screen.findByText(/· 17/)
  expect(screen.getByText(/2 → 4/)).toBeTruthy()
  expect(screen.queryByRole('checkbox')).toBeNull()
  expect(api).toHaveBeenCalledExactlyOnceWith('/detections?rule_id=demo%2B1&page_size=1')
})

it('requires explicit confirmation and refreshes only after a successful state change',async()=>{
  vi.stubGlobal('matchMedia',()=>({matches:true}))
  vi.mocked(api).mockResolvedValueOnce({total:0}).mockRejectedValueOnce(new Error()).mockResolvedValueOnce({})
  const refresh=vi.fn()
  render(<RulePreview rule={rule} language="en" canManage close={vi.fn()} refresh={refresh}/>)
  const button=screen.getByRole('button',{name:'Disable'})
  fireEvent.click(button)
  expect(api).toHaveBeenCalledTimes(1)
  fireEvent.click(screen.getByRole('checkbox'))
  fireEvent.click(button)
  await screen.findByRole('alert')
  expect(refresh).not.toHaveBeenCalled()
  fireEvent.click(button)
  await waitFor(()=>expect(refresh).toHaveBeenCalledTimes(1))
  expect(api).toHaveBeenLastCalledWith('/rules/123',{method:'PATCH',body:JSON.stringify({enabled:false})})
})

it('limits asset details and expands them without dropping associated events',()=>{
  const events=Array.from({length:65},(_,i)=>({...event,id:String(i),host_id:'host-'+i}))
  render(<Assets events={events} language="en"/>)
  expect(screen.getAllByRole('article')).toHaveLength(25)
  fireEvent.click(screen.getByText(/Show more/))
  expect(screen.getAllByRole('article')).toHaveLength(50)
  const option=screen.getByRole('option',{name:'Device · host-64 (1)'}) as HTMLOptionElement
  fireEvent.change(screen.getByRole('combobox'),{target:{value:option.value}})
  expect(screen.getAllByRole('listitem')).toHaveLength(1)
})

it('previews, confirms and activates the selected prior version with a concurrency check',async()=>{
  vi.stubGlobal('matchMedia',()=>({matches:true}))
  const difference={current:2,target:1,changed_fields:['count']}
  vi.mocked(api).mockResolvedValueOnce({total:2}).mockResolvedValue(difference)
  const refresh=vi.fn()
  const confirm=vi.spyOn(window,'confirm').mockReturnValue(false)
  try{
    render(<RulePreview rule={rule} language="en" canManage close={vi.fn()} refresh={refresh}/>)
    fireEvent.click(screen.getByText('Compare versions and settings'))
    expect(screen.queryByText(/Activate this version/)).toBeNull()
    fireEvent.click(screen.getByText('Compare on server'))
    const activate=await screen.findByText('Activate this version v1')
    const payload={method:'POST',body:JSON.stringify({expected_current:2,target:1})}
    expect(api).toHaveBeenLastCalledWith('/rules/123/preview',payload)
    fireEvent.click(activate)
    expect(api).toHaveBeenCalledTimes(2)
    confirm.mockReturnValue(true)
    fireEvent.click(activate)
    await waitFor(()=>expect(refresh).toHaveBeenCalledOnce())
    expect(api).toHaveBeenLastCalledWith('/rules/123/activate',payload)
  }finally{confirm.mockRestore()}
})
