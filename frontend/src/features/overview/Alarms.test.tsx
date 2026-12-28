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
  const old = {id:'1',severity:'critical',title:'Existing',created_at:'2026-12-28T12:00:00Z'}
  const next = {id:'2',severity:'high',title:'New finding',created_at:'2026-12-28T12:00:00Z'}
  let items = [old]
  let failed = false
  vi.stubGlobal('fetch',vi.fn(async()=>failed ? new Response('',{status:503}) : Response.json({items})))
  const view = render(<Harness/>)
  const tick = (ms=15000)=>act(async()=>{await vi.advanceTimersByTimeAsync(ms)})
  await tick(0)
  const bell = (n:number)=>screen.getByRole('button',{name:'Alarm center · '+n})
  expect(bell(0)).toBeTruthy()
  items=[next,old,{id:'3',severity:'medium',title:'Routine',created_at:'2026-12-28T12:00:00Z'}]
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

it('plays one distinct tone per new priority batch and stops immediately on mute',async()=>{
  vi.useFakeTimers()
  const notes:number[]=[]
  const close=vi.fn(async()=>{})
  vi.stubGlobal('AudioContext',class {
    state='running'
    currentTime=0
    close=close
    createOscillator(){
      const frequency={value:0}
      return {frequency,connect:vi.fn(),start:()=>notes.push(frequency.value),stop:vi.fn()}
    }
    createGain(){
      return {connect:vi.fn(),gain:{setValueAtTime:vi.fn(),linearRampToValueAtTime:vi.fn(),exponentialRampToValueAtTime:vi.fn()}}
    }
  })
  const items=[{id:'first',severity:'critical',title:'Initial',created_at:'2026-12-28T12:00:00Z'}]
  vi.stubGlobal('fetch',vi.fn(async()=>Response.json({items})))
  const view=render(<Harness scope="sound-test"/>)
  const tick=async(ms=15000)=>act(async()=>{await vi.advanceTimersByTimeAsync(ms)})
  const button=()=>screen.getByRole('switch',{name:'Alarm sound'})
  fireEvent.click(screen.getByRole('button',{name:/Alarm center/}))
  expect(button().getAttribute('aria-checked')).toBe('false')
  fireEvent.click(button())
  await tick(0)
  expect(notes).toEqual([])
  items.push({id:'2',severity:'high',title:'High',created_at:'2026-12-28T12:00:00Z'})
  await tick()
  expect(notes.splice(0)).toEqual([523,659])
  items.push({id:'3',severity:'high',title:'High',created_at:'2026-12-28T12:00:00Z'},{id:'4',severity:'critical',title:'Critical',created_at:'2026-12-28T12:00:00Z'})
  await tick()
  await tick()
  expect(notes.splice(0)).toEqual([880,1175,880])
  fireEvent.click(screen.getByText('Test high'))
  fireEvent.click(screen.getByText('Test critical'))
  expect(notes.splice(0)).toEqual([523,659,880,1175,880])
  view.unmount()
  render(<Harness scope="sound-test"/>)
  fireEvent.click(screen.getByRole('button',{name:/Alarm center/}))
  expect(button().getAttribute('aria-checked')).toBe('true')
  await tick(0)
  fireEvent.click(button())
  expect(close).toHaveBeenCalledTimes(2)
  items.push({id:'5',severity:'critical',title:'Muted',created_at:'2026-12-28T12:00:00Z'})
  await tick()
  expect(notes).toEqual([])
  localStorage.removeItem('sentinel.alarm.sound.sound-test')
})
