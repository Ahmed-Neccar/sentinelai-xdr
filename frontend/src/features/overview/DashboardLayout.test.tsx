import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import DashboardLayout from './DashboardLayout'

afterEach(()=>{cleanup();vi.restoreAllMocks();localStorage.clear()})
function show(key='one'){
  render(<DashboardLayout storageKey={key} language="en">
    {Array.from({length:7},(_,i)=><div key={i}>{i}</div>)}
  </DashboardLayout>)
  fireEvent.click(screen.getByText('Edit dashboard layout'))
}
const order=()=>document.querySelector('.bento')!.textContent
it('restores only this profile, keeps event filters and resets widths and order',()=>{
  localStorage.setItem('views','keep')
  show()
  fireEvent.click(screen.getByLabelText('Risk down'))
  fireEvent.click(screen.getByLabelText('Risk full width'))
  cleanup();show('two')
  expect(order()).toBe('0123456')
  cleanup();show()
  expect(order()).toBe('1023456')
  expect(document.querySelector('.bento')?.getAttribute('data-wide')).toBe('0')
  fireEvent.click(screen.getByText('Reset layout'))
  expect(order()).toBe('0123456')
  expect(document.querySelector('.bento')?.getAttribute('data-wide')).toBe('')
  expect(localStorage.getItem('views')).toBe('keep')
})
it('rejects duplicate widgets and reports storage failures',()=>{
  localStorage.setItem('one',JSON.stringify(Array(7).fill({id:0,wide:true})))
  show()
  expect(order()).toBe('0123456')
  vi.spyOn(Storage.prototype,'setItem').mockImplementation(()=>{throw Error()})
  fireEvent.click(screen.getByLabelText('Risk up'))
  expect(order()).toBe('0123456')
  fireEvent.click(screen.getByLabelText('Risk down'))
  expect(screen.getByRole('status').textContent).toContain('could not')
})
it('ignores external drops and moves a dragged row once',()=>{
  show()
  const rows=screen.getAllByRole('listitem')
  fireEvent.drop(rows[3])
  expect(order()).toBe('0123456')
  fireEvent.dragStart(rows[0],{dataTransfer:{setData:vi.fn()}})
  fireEvent.drop(rows[3])
  expect(order()).toBe('1230456')
})
