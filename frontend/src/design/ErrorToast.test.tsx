import { cleanup, fireEvent, render } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { ErrorToast } from './ErrorToast'

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

it('keeps dismissal outside the scroll area and resets the next error without stealing focus', () => {
  vi.stubGlobal('ResizeObserver', undefined)
  const dismiss = vi.fn()
  const toast = (message: string) => <ErrorToast message={message} closeLabel="Close" dismiss={dismiss}/>
  const long = 'synthetic'.repeat(500)
  const view = render(toast(long))
  const text = view.getByText(long)
  const button = view.getByRole('button', {name:'Close'})
  expect(text.contains(button)).toBe(false)
  let height = 500
  Object.defineProperties(text, {scrollHeight:{get:()=>height},clientHeight:{value:44}})
  fireEvent.resize(window)
  expect(text.tabIndex).toBe(0)
  text.scrollTop = 200
  button.focus()
  height = 16
  view.rerender(toast('Retry'))
  expect(text.scrollTop).toBe(0)
  expect(text.tabIndex).toBe(-1)
  expect(document.activeElement).toBe(button)
  fireEvent.click(button)
  expect(dismiss).toHaveBeenCalledOnce()
})
