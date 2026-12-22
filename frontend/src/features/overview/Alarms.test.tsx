import {act, cleanup, fireEvent, render, screen} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import {AlarmBell, useAlarmFeed} from './Alarms'

function Harness({scope='A'}:{scope?:string}) {
  const feed = useAlarmFeed(scope)
  return <AlarmBell feed={feed} language="en"/>
}

afterEach(()=>{cleanup();vi.useRealTimers();vi.unstubAllGlobals()})

it('baselines the first poll, counts new priority IDs once and retains read state after recovery',async()=>{
  vi.useFakeTimers()
  const old = {id:'1',severity:'critical',title:'Existing'}
  const next = {id:'2',severity:'high',title:'New finding'}
  let items = [old]
  let failed = false
  vi.stubGlobal('fetch',vi.fn(async()=>failed ? new Response('',{status:503}) : Response.json({items})))
  const view = render(<Harness/>)
  const tick = (ms=15000)=>act(async()=>{await vi.advanceTimersByTimeAsync(ms)})
  await tick(0)
  const bell = (n:number)=>screen.getByRole('button',{name:'Alarm center · '+n})
  expect(bell(0)).toBeTruthy()
  items=[next,old,{id:'3',severity:'medium',title:'Routine'}]
  await tick()
  fireEvent.click(bell(1))
  expect(screen.queryByText('Routine')).toBeNull()
  fireEvent.click(screen.getByText('Mark all as read'))
  failed=true
  await tick()
  expect(screen.getAllByText(/Feed unavailable/).length).toBeGreaterThan(0)
  failed=false
  await tick()
  expect(bell(0)).toBeTruthy()
  expect(screen.queryByText(/Feed unavailable/)).toBeNull()
  view.rerender(<Harness scope="B"/>)
  expect(screen.queryByText('Existing')).toBeNull()
})
