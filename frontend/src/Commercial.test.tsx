import {afterEach,it,expect,vi} from 'vitest'
import {cleanup,render,screen,fireEvent,act} from '@testing-library/react'
import {Layout} from './Layout'
import {useFeed,uniqueEvents} from './Feed'

afterEach(()=>{cleanup();localStorage.clear();vi.useRealTimers()})
const panel=(storage:string)=><Layout storage={storage} tr={false}>{Array.from({length:7},(_,i)=><span key={i}>{i}</span>)}</Layout>
const order=()=>document.querySelector('.bento')?.textContent
it('restores personal order and size separately from saved filters',()=>{
  localStorage.setItem('sentinel.views.v1.a','filters')
  render(panel('a'))
  fireEvent.click(screen.getByText('Edit dashboard'))
  fireEvent.keyDown(screen.getByLabelText('Risk down'),{key:'ArrowDown'})
  fireEvent.click(screen.getByLabelText('Risk size'))
  cleanup()
  render(panel('b'))
  expect(order()).toBe('0123456')
  cleanup()
  render(panel('a'))
  expect(order()).toBe('1023456')
  expect(document.querySelector('.expanded-widget')?.textContent).toBe('0')
  expect(localStorage.getItem('sentinel.views.v1.a')).toBe('filters')
})
it('drops and resets widgets',()=>{
  render(panel('a'))
  fireEvent.drop(screen.getByLabelText('Findings up').parentElement!,{dataTransfer:{getData:()=>'0'}})
  expect(order()).toBe('1203456')
  fireEvent.click(screen.getByText('Restore defaults'))
  expect(order()).toBe('0123456')
})
it('pauses, resumes, retries and deduplicates snapshots',async()=>{
  vi.useFakeTimers()
  const load=vi.fn(async()=>{vi.setSystemTime(Date.now()+20)})
  const cancel=vi.fn()
  function Feed(){return useFeed(true,load,true,false,cancel)}
  render(<Feed/>)
  await act(async()=>{})
  screen.getByText(/20 ms/)
  fireEvent.click(screen.getByText('Pause'))
  expect(cancel).toHaveBeenCalled()
  await act(()=>vi.advanceTimersByTimeAsync(6000))
  expect(load).toHaveBeenCalledTimes(1)
  fireEvent.click(screen.getByText('Resume'))
  await act(()=>vi.advanceTimersByTimeAsync(5100))
  expect(load).toHaveBeenLastCalledWith(true)
  fireEvent.click(screen.getByText('Reconnect'))
  expect(load).toHaveBeenCalledTimes(4)
  expect(uniqueEvents([{id:1},{id:1},{id:2},{},{}])).toHaveLength(4)
})

it('recovers from a rejected polling request and stops when unmounted',async()=>{
 vi.useFakeTimers()
 const load=vi.fn().mockRejectedValueOnce(Error()).mockResolvedValue(undefined)
 function Feed(){return useFeed(true,load,false,false,vi.fn())}
 const view=render(<Feed/>)
 await act(async()=>{})
 screen.getByText('Reconnecting')
 await act(()=>vi.advanceTimersByTimeAsync(5000))
 screen.getByText('Live')
 expect(load).toHaveBeenLastCalledWith(true)
 view.unmount()
 await act(()=>vi.advanceTimersByTimeAsync(10000))
 expect(load).toHaveBeenCalledTimes(2)
})
