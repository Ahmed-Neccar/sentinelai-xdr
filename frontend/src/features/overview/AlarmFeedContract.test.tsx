import {act,cleanup,render,screen,within} from '@testing-library/react'
import {afterEach,expect,it,vi} from 'vitest'
import {useAlarmFeed} from './Alarms'
import BentoOverview from './BentoOverview'
import {translate} from '../../i18n'
vi.mock('../../SystemHealth',()=>({default:()=>null}))
afterEach(()=>{cleanup();vi.unstubAllGlobals();vi.useRealTimers()})
const item={id:'fixture-1',title:'Synthetic alarm',severity:'high',created_at:'2026-12-28T12:00:00Z'}
const tick=(ms=0)=>act(async()=>{await vi.advanceTimersByTimeAsync(ms)})
function Probe(){const feed=useAlarmFeed('test-fixture');return <div data-testid="feed">{JSON.stringify({failed:feed.failed,updated:!!feed.updated,ids:feed.items.map(x=>x.id),unread:feed.unread})}</div>}
const observed=()=>JSON.parse(screen.getByTestId('feed').textContent!)
it.each([
  [{...item,severity:'unexpected'}],
  [{...item,severity:42}],
  [item,item],
  [{...item,title:{bad:'shape'}}],
  [{...item,created_at:'not-a-date'}],
  [{...item,summary:{bad:'shape'}}],
  [{...item,mitre:[null]}],
  [{...item,mitre:[{justification:{bad:'shape'}}]}],
])('does not confirm malformed or duplicate finding records %#',async(...rows)=>{
  vi.useFakeTimers();vi.stubGlobal('fetch',vi.fn(async()=>Response.json({items:rows})))
  render(<Probe/>);await tick()
  expect(observed()).toEqual({failed:true,updated:false,ids:[],unread:[]})
})
it.each(['en','tr'] as const)('retains the confirmed risk on malformed refresh and recovers with confirmed empty (%s)',async language=>{
  vi.useFakeTimers();let items:any[]=[item]
  vi.stubGlobal('fetch',vi.fn(async(url:string)=>{
    if(url.includes('/detections?'))return Response.json({items})
    if(url.endsWith('/dashboard/summary'))return Response.json({event_count:1,detection_count:1,open_cases:0})
    if(url.includes('/ingest/live/sessions'))return Response.json([])
    return Response.json({items:[]})
  }))
  render(<BentoOverview language={language} setSection={vi.fn()} setError={vi.fn()}/>)
  await tick();const risk=within(screen.getByRole('region',{name:translate('Threat pulse and risk',language)}))
  expect(risk.getByRole('meter').getAttribute('aria-valuenow')).toBe('20')
  items=[{...item,severity:'invalid'}];await tick(15000)
  expect(risk.getByRole('meter').getAttribute('aria-valuenow')).toBe('20')
  expect(risk.getByRole('meter').getAttribute('aria-label')).toContain(language==='tr'?'Son doğrulanan':'Last confirmed')
  items=[];await tick(15000)
  expect(risk.getByRole('meter').getAttribute('aria-valuenow')).toBe('0')
  expect(risk.getByRole('meter').getAttribute('aria-label')).not.toContain(language==='tr'?'Son doğrulanan':'Last confirmed')
})
