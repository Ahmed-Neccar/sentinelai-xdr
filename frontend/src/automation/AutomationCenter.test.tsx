import { fireEvent, render, screen, waitFor, cleanup } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { api } from '../services/http'
import AutomationCenter from './AutomationCenter'

vi.mock('../services/http', () => ({api: vi.fn()}))
afterEach(cleanup)

it('submits ordered synthetic steps against the displayed version', async () => {
  vi.mocked(api).mockResolvedValue({write:true, versions:[], samples:{}})
  render(<AutomationCenter/>)
  fireEvent.click(await screen.findByText('Adım ekle'))
  fireEvent.click(screen.getByText('Sürüm öner'))
  await waitFor(()=>expect(api).toHaveBeenCalledWith('/automation', {
    method:'POST', body:JSON.stringify({book:'triage',base:0,steps:[
      {action:'simulate_host_isolation',seconds:30},
      {action:'simulate_account_disable',seconds:10}],
      trigger:'alert',scope:'lab-a',minimum:70,ttl_minutes:15})
  }))
  await screen.findByText('Kaydedildi')
})

it('keeps audit access read only', async () => {
  vi.mocked(api).mockResolvedValue({write:false,approve:false,versions:[{
    book:'triage',version:1,steps:[],audit:[],runs:{},expires:'2099-01-01'
  }],samples:{}})
  render(<AutomationCenter/>)
  await screen.findByText('Denetim')
  expect(screen.getAllByRole('button').map(b=>b.textContent)).toEqual(['Yenile'])
})

it('shows synthetic evidence and disables further runs after revocation', async () => {
  const version = {
    book:'triage',version:1,approved_by:'admin',expires:'2099-01-01',steps:[],audit:[],
    runs:{
      a:{status:'simulated',duration_seconds:4,reasons:[],timeline:[
        {offset_seconds:0,seconds:4,action:'simulate_host_isolation'}]},
      b:{status:'skipped',duration_seconds:0,reasons:['minimum'],timeline:[]}
    }
  }
  const state = {write:true,approve:true,versions:[version],samples:{a:[],b:[],c:[]}}
  vi.mocked(api).mockResolvedValueOnce(state).mockResolvedValueOnce({})
    .mockResolvedValue({...state,versions:[{...version,revoked_by:'admin'}]})
  render(<AutomationCenter/>)
  fireEvent.click(await screen.findByText('Simüle edildi · 4 sn'))
  screen.getByText('0–4 sn · simulate_host_isolation')
  fireEvent.click(screen.getByText('Atlandı · 0 sn'))
  screen.getByText('Puan eşik altında')
  screen.getByText('Simüle et')
  fireEvent.click(screen.getByText('Onayı geri al'))
  await screen.findByText(/Onay geri alındı/)
  expect(api).toHaveBeenCalledWith('/automation/triage/1/revoke',{method:'POST',body:'{}'})
  expect(screen.queryByText('Simüle et')).toBeNull()
  expect(screen.queryByText('Onayla')).toBeNull()
})

it('previews keyboard order, invalidates it on drop and saves the new order', async () => {
  const state = {write:true,versions:[],samples:{}}
  const request = vi.fn().mockResolvedValueOnce(state).mockResolvedValueOnce({
    demo:{status:'simulated',duration_seconds:40,reasons:[],timeline:[
      {offset_seconds:0,seconds:10,action:'simulate_account_disable'},
      {offset_seconds:10,seconds:30,action:'simulate_host_isolation'}]}
  }).mockResolvedValue(state)
  render(<AutomationCenter language="en" apiRequest={request}/>)
  fireEvent.click(await screen.findByText('Add step'))
  fireEvent.keyDown(screen.getByLabelText('Up 2'),{altKey:true,key:'ArrowUp'})
  fireEvent.click(screen.getByText('Preview'))
  await screen.findByText('Preview ready')
  expect(request.mock.calls[1][0]).toBe('/automation/preview')
  expect(JSON.parse(request.mock.calls[1][1].body).steps[0].seconds).toBe(10)
  const last = screen.getByText('10–40 s · simulate_host_isolation')
  expect(last.style.animationDelay).toBe('450ms')
  const handles = screen.getAllByText(/Drag/)
  fireEvent.dragStart(handles[0],{dataTransfer:{setData:vi.fn()}})
  fireEvent.drop(handles[1])
  expect(last.isConnected).toBe(false)
  fireEvent.click(screen.getByText('Propose version'))
  await screen.findByText('Saved')
  expect(JSON.parse(request.mock.calls[2][1].body).steps[0].seconds).toBe(30)
})

it('requires a different approver and shows conflict feedback', async () => {
  const state = {actor:'a',approve:true,samples:{},versions:[{
    author:'a',book:'triage',version:2,steps:[],audit:[],runs:{},expires:'2099-01-01'
  }]}
  const request = vi.fn().mockResolvedValueOnce(state).mockResolvedValueOnce({...state,actor:'b'})
    .mockRejectedValueOnce(new Error('Version expired'))
  render(<AutomationCenter language="en" apiRequest={request}/>)
  await screen.findByText('Audit')
  expect(screen.queryByText('Approve')).toBeNull()
  fireEvent.click(screen.getByText('Refresh'))
  fireEvent.click(await screen.findByText('Approve'))
  await screen.findByText('Version expired')
  expect(request).toHaveBeenLastCalledWith('/automation/triage/2/approve',{method:'POST',body:'{}'})
})

it('requests only the approved sample and renders its history', async () => {
  const version = {book:'triage',version:3,approved_by:'b',author:'a',
    steps:[],audit:[],runs:{},expires:'2099-01-01'}
  const state = {write:true,samples:{'demo-1':['alert','lab-a',90]},versions:[version]}
  const runs = {'demo-1':{status:'simulated',duration_seconds:5,reasons:[],
    timeline:[{action:'simulate_host_isolation',offset_seconds:0,seconds:5}]}}
  const request = vi.fn().mockResolvedValueOnce(state).mockResolvedValueOnce(runs['demo-1'])
    .mockResolvedValueOnce({...state,versions:[{...version,runs}]})
  render(<AutomationCenter language="en" apiRequest={request}/>)
  fireEvent.click(await screen.findByText('Simulate'))
  await screen.findByText('Simulated · 5 s')
  expect(request).toHaveBeenCalledWith('/automation/triage/3/simulate',{
    method:'POST',body:'{"sample":"demo-1"}'})
  expect(screen.queryByText('Simulate')).toBeNull()
})

it('shows local drafts and allows compensation after cancellation', async () => {
  const row = {book:'triage',version:1,author:'a',requires_approval:false,source:'ml',
    steps:[],audit:[],expires:'2099-01-01',runs:{}}
  const state = {write:true,actor:'a',samples:{'demo-1':[]},versions:[row]}
  const run = {status:'simulated',duration_seconds:2,reasons:[],timeline:[],
    artifacts:[{id:'d',kind:'draft',state:'unsent'}]}
  const saved = {...row,runs:{'demo-1':run}}
  const request = vi.fn().mockResolvedValueOnce(state).mockResolvedValueOnce({})
    .mockResolvedValueOnce({...state,versions:[saved]}).mockResolvedValueOnce({})
    .mockResolvedValueOnce({...state,versions:[{...saved,cancelled_by:'a'}]})
    .mockResolvedValueOnce({}).mockResolvedValue({...state,versions:[{...saved,cancelled_by:'a',
      runs:{'demo-1':{...run,status:'rolled_back',artifacts:[],undo:['notification_draft']}}}]})
  render(<AutomationCenter language="en" apiRequest={request}/>)
  fireEvent.click(await screen.findByText('Simulate'))
  await screen.findByText(/unsent/)
  fireEvent.click(screen.getByText('Cancel'))
  await screen.findByText(/Cancelled/)
  fireEvent.click(screen.getByText('Roll back simulation'))
  await screen.findByText(/Rolled back/)
  expect(request.mock.calls[3][0]).toBe('/automation/triage/1/cancel')
  expect(request.mock.calls[5][0]).toBe('/automation/triage/1/rollback')
})

it('previews an unavailable product using the offline step contract', async () => {
  const action = 'simulate_host_isolation'
  const request = vi.fn().mockResolvedValueOnce({
    write:true, versions:[], samples:{}, products:{[action]:'Lab EDR'}
  }).mockResolvedValueOnce({'demo-1':{
    status:'failed', timeline:[], reasons:[], duration_seconds:0,
    failure:{product:'Lab EDR',action,status:'failed'}
  }})
  render(<AutomationCenter apiRequest={request}/>)
  fireEvent.click(await screen.findByLabelText(/Lab EDR/))
  fireEvent.click(screen.getByText('Önizle'))
  await screen.findByText('Lab EDR · simulate_host_isolation · Hata')
  expect(request.mock.calls[1][0]).toBe('/automation/preview')
  expect(JSON.parse(request.mock.calls[1][1].body).steps).toEqual([{action,seconds:30,unavailable:true}])
})
