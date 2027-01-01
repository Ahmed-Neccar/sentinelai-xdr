import { fireEvent, render, screen, waitFor, cleanup } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { api } from '../services/http'
import AutomationCenter from './AutomationCenter'
import { audit, center, version as fixtureVersion, step, timelineStep, simulated, skipped, failed, preview } from './automationTestFixtures'

const skipAudit = (sample:string) => audit('skipped',{sample,attempts:[]})
const skippedAudit = [skipAudit('demo-2'),skipAudit('demo-3')]

vi.mock('../services/http', () => ({api: vi.fn()}))
afterEach(()=>{cleanup();vi.mocked(api).mockReset()})

it('submits ordered synthetic steps against the displayed version', async () => {
  vi.mocked(api).mockResolvedValueOnce(center()).mockResolvedValueOnce({version:1})
    .mockResolvedValue(center({versions:[fixtureVersion({steps:[step(),step('simulate_account_disable',10)]})]}))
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
  vi.mocked(api).mockResolvedValue(center({write:false,versions:[fixtureVersion()]}))
  render(<AutomationCenter/>)
  await screen.findByText('Denetim')
  expect(screen.getAllByRole('button').map(b=>b.textContent)).toEqual(['Yenile'])
})

it('shows synthetic evidence and disables further runs after revocation', async () => {
  const version = fixtureVersion({
    approved_by:'admin',steps:[step('simulate_host_isolation',4)],
    audit:[audit(),audit('approved',{actor:'admin'}),audit('simulated',{sample:'demo-1',attempts:[
      {product:'Lab EDR',action:'simulate_host_isolation',status:'simulated'}
    ]}),skipAudit('demo-2')],
    runs:{'demo-1':simulated([timelineStep('simulate_host_isolation',4)]),'demo-2':skipped()}
  })
  const state = center({approve:true,versions:[version]})
  vi.mocked(api).mockResolvedValueOnce(state).mockResolvedValueOnce({status:'revoked'})
    .mockResolvedValue({...state,versions:[{...version,revoked_by:'admin'}]})
  render(<AutomationCenter/>)
  fireEvent.click(await screen.findByText('Simüle edildi · 4 sn'))
  screen.getByText('0–4 sn · Lab EDR · simulate_host_isolation')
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
  const state = center()
  const request = vi.fn().mockResolvedValueOnce(state).mockResolvedValueOnce(preview(simulated([
    timelineStep('simulate_account_disable',10),timelineStep('simulate_host_isolation',30,10)
  ]))).mockResolvedValueOnce({version:1}).mockResolvedValue(center({versions:[fixtureVersion({steps:[step(),step('simulate_account_disable',10)]})]}))
  render(<AutomationCenter language="en" apiRequest={request}/>)
  fireEvent.click(await screen.findByText('Add step'))
  fireEvent.keyDown(screen.getByLabelText('Up 2'),{altKey:true,key:'ArrowUp'})
  fireEvent.click(screen.getByText('Preview'))
  await screen.findByText('Preview ready')
  expect(request.mock.calls[1][0]).toBe('/automation/preview')
  expect(JSON.parse(request.mock.calls[1][1].body).steps[0].seconds).toBe(10)
  const last = screen.getByText('10–40 s · Lab EDR · simulate_host_isolation')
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
  const state = center({actor:'a',approve:true,versions:[fixtureVersion({author:'a',version:2})]})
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
  const otherRuns={'demo-2':skipped(['trigger','scope','minimum']),'demo-3':skipped()}
  const version = fixtureVersion({version:3,approved_by:'b',author:'a',
    steps:[step('simulate_host_isolation',5)],runs:otherRuns,audit:[audit(),audit('approved',{actor:'b'}),...skippedAudit]})
  const state = center({versions:[version]})
  const runs = {...otherRuns,'demo-1':simulated([timelineStep('simulate_host_isolation',5)])}
  const request = vi.fn().mockResolvedValueOnce(state).mockResolvedValueOnce(runs['demo-1'])
    .mockResolvedValueOnce({...state,versions:[{...version,runs,audit:[...version.audit,audit('simulated',{sample:'demo-1',attempts:[
      {product:'Lab EDR',action:'simulate_host_isolation',status:'simulated'}
    ]})]}]})
  render(<AutomationCenter language="en" apiRequest={request}/>)
  fireEvent.click(await screen.findByText('Simulate'))
  await screen.findByText('Simulated · 5 s')
  expect(request).toHaveBeenCalledWith('/automation/triage/3/simulate',{
    method:'POST',body:'{"sample":"demo-1"}'})
  expect(screen.queryByText('Simulate')).toBeNull()
})

it('shows local drafts and allows compensation after cancellation', async () => {
  const otherRuns={'demo-2':skipped(['trigger','scope','minimum']),'demo-3':skipped()}
  const row = fixtureVersion({author:'a',requires_approval:false,source:'ml',
    steps:[step('notification_draft',2)],runs:otherRuns,audit:[audit(),...skippedAudit]})
  const state = center({actor:'a',versions:[row]})
  const run = {...simulated([timelineStep('notification_draft',2)]),
    artifacts:[{id:'d',kind:'draft',state:'unsent',body:'Synthetic review'}]}
  const saved = {...row,audit:[...row.audit,audit('simulated',{sample:'demo-1',attempts:[
    {product:'Local',action:'notification_draft',status:'simulated'}
  ]})],runs:{...otherRuns,'demo-1':run}}
  const rolledBack={...run,status:'rolled_back',artifacts:[{...run.artifacts[0],state:'void'}],undo:['notification_draft']}
  const request = vi.fn().mockResolvedValueOnce(state).mockResolvedValueOnce(run)
    .mockResolvedValueOnce({...state,versions:[saved]}).mockResolvedValueOnce({status:'cancelled'})
    .mockResolvedValueOnce({...state,versions:[{...saved,cancelled_by:'a'}]})
    .mockResolvedValueOnce(rolledBack).mockResolvedValue({...state,versions:[{...saved,cancelled_by:'a',
      audit:[...saved.audit,audit('cancelled'),audit('rolled_back',{sample:'demo-1',attempts:[
        {product:'Local',action:'void',status:'rolled_back'}
      ]})],runs:{...otherRuns,'demo-1':rolledBack}}]})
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
  const request = vi.fn().mockResolvedValueOnce(center()).mockResolvedValueOnce(preview(failed(action)))
  render(<AutomationCenter apiRequest={request}/>)
  fireEvent.click(await screen.findByLabelText(/Lab EDR/))
  fireEvent.click(screen.getByText('Önizle'))
  await screen.findByText('Lab EDR · simulate_host_isolation · Hata')
  screen.getByText('Tamamlanan 0 · Atlanan 2 · Başarısız 1 · Zaman aşımı 0')
  expect(request.mock.calls[1][0]).toBe('/automation/preview')
  expect(JSON.parse(request.mock.calls[1][1].body).steps).toEqual([{action,seconds:30,unavailable:true}])
})

it('distinguishes skipped samples from timeouts and clears the preview when steps change', async () => {
  const request = vi.fn().mockResolvedValueOnce(center())
    .mockResolvedValueOnce(preview(skipped()))
    .mockResolvedValueOnce(preview(failed('simulate_host_isolation', 'timeout')))
  render(<AutomationCenter language="en" apiRequest={request}/>)
  const minimum = await screen.findByLabelText('Minimum score')
  fireEvent.change(minimum, {target: {value: '91'}})
  fireEvent.click(screen.getByText('Preview'))
  await screen.findByText('Completed 0 · Skipped 3 · Failed 0 · Timeout 0')
  screen.getByText(/No samples matched/)
  fireEvent.change(minimum, {target: {value: '70'}})
  fireEvent.change(screen.getByLabelText('Validity (min)'), {target: {value: '1'}})
  fireEvent.change(screen.getByLabelText('Duration (s)'), {target: {value: '61'}})
  fireEvent.click(screen.getByText('Preview'))
  await screen.findByText('Completed 0 · Skipped 2 · Failed 0 · Timeout 1')
  screen.getByText(/Compare cumulative step time/)
  expect(screen.queryByText(/No samples matched/)).toBeNull()
  fireEvent.click(screen.getByText('Add step'))
  expect(screen.queryByText('Simulation summary')).toBeNull()
  screen.getByText('Draft changed. Preview again.')
  expect(request).toHaveBeenCalledTimes(3)
})
