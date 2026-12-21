import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import CommandPalette from './CommandPalette'

afterEach(cleanup)

function setup(language = 'en') {
  const select = vi.fn()
  render(<CommandPalette language={language} items={[{id:'cases', name:'Cases'}, {id:'work', name:'İşler'}]} select={select}/>)
  return select
}

it('returns focus on Escape and selects with arrows', () => {
  const select = setup()
  const trigger = screen.getByRole('button')
  trigger.focus()
  fireEvent.keyDown(trigger, { key:'k', ctrlKey:true })
  expect(document.activeElement).toBe(screen.getByRole('textbox'))
  fireEvent.keyDown(document, {key:'Escape'})
  expect(document.activeElement).toBe(trigger)
  fireEvent.click(trigger)
  fireEvent.keyDown(screen.getByRole('textbox'), {key:'ArrowUp'})
  expect(document.activeElement).toBe(screen.getByText('İşler'))
  fireEvent.keyDown(document.activeElement!, {key:'ArrowDown'})
  expect(document.activeElement).toBe(screen.getByText('Cases'))
  fireEvent.click(screen.getByText('Cases'))
  expect(select).toHaveBeenCalledWith('cases')
  expect(document.activeElement).toBe(trigger)
})

it('does not open over another dialog or navigate to unavailable pages', () => {
  const select = setup('tr')
  const other = render(<div role="dialog"/>)
  fireEvent.keyDown(window, {key:'k', metaKey:true})
  expect(screen.queryByRole('textbox')).toBeNull()
  other.unmount()
  fireEvent.keyDown(window, {key:'k', metaKey:true})
  const input = screen.getByRole('textbox')
  fireEvent.change(input, {target:{value:'Users'}})
  fireEvent.keyDown(input, {key:'Enter'})
  expect(screen.getByRole('status').textContent).toBe('Sonuç bulunamadı')
  expect(select).not.toHaveBeenCalled()
  fireEvent.change(input, {target:{value:'iş'}})
  fireEvent.keyDown(input, {key:'Enter'})
  expect(select).toHaveBeenCalledWith('work')
})

it.each([
  ['ArrowDown', 'Cases'],
  ['ArrowUp', 'İşler'],
])('leaves %s to the IME and resumes navigation after composition', (key, result) => {
  setup()
  fireEvent.click(screen.getByRole('button'))
  const input = screen.getByRole('textbox')
  expect(document.activeElement).toBe(input)
  expect(fireEvent.keyDown(input, { key, isComposing: true, cancelable: true })).toBe(true)
  expect(document.activeElement).toBe(input)
  expect(fireEvent.keyDown(input, { key, cancelable: true })).toBe(false)
  expect(document.activeElement).toBe(screen.getByText(result))
})

it.each([
  ['ArrowDown', 'Cases'],
  ['ArrowUp', 'İşler'],
])('preserves Shift+%s selection and navigates with the plain arrow', (key, result) => {
  setup()
  fireEvent.click(screen.getByRole('button'))
  const input = screen.getByRole('textbox')
  expect(document.activeElement).toBe(input)
  expect(fireEvent.keyDown(input, { key, shiftKey: true, cancelable: true })).toBe(true)
  expect(document.activeElement).toBe(input)
  expect(fireEvent.keyDown(input, { key, cancelable: true })).toBe(false)
  expect(document.activeElement).toBe(screen.getByText(result))
})
