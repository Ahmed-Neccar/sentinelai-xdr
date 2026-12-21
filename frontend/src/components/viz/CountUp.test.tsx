// @vitest-environment jsdom
import { act, cleanup, render } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import CountUp from './CountUp'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

it('exposes the localized target from the first render and throughout updates', () => {
  vi.stubGlobal('matchMedia', () => ({ matches: false }))
  vi.spyOn(performance, 'now').mockReturnValue(0)
  const frames = vi.fn<Window['requestAnimationFrame']>(() => 1)
  vi.stubGlobal('requestAnimationFrame', frames)
  vi.stubGlobal('cancelAnimationFrame', vi.fn())
  const { container, rerender } = render(<CountUp value={2000} locale="de-DE" duration={100} />)
  const check = (visual: string, target: string) => {
    expect(container.querySelector('[aria-hidden="true"]')?.textContent).toBe(visual)
    const copy = container.cloneNode(true) as HTMLElement
    copy.querySelectorAll('[aria-hidden="true"]').forEach(node => node.remove())
    expect(copy.textContent).toBe(target)
  }
  check('0', '2.000')
  act(() => frames.mock.calls[0][0](50))
  check('1.750', '2.000')
  rerender(<CountUp value={3500} locale="en-US" duration={100} />)
  check('1,750', '3,500')
  act(() => frames.mock.calls[frames.mock.calls.length - 1][0](100))
  check('3,500', '3,500')
})

it('shows the target immediately without scheduling frames for reduced motion', () => {
  vi.stubGlobal('matchMedia', (query: string) => ({ matches: query === '(prefers-reduced-motion: reduce)' }))
  const frames = vi.fn()
  vi.stubGlobal('requestAnimationFrame', frames)
  const { container } = render(<CountUp value={1234} locale="tr-TR" />)
  expect(container.querySelector('[aria-hidden="true"]')?.textContent).toBe('1.234')
  expect(container.querySelector('[aria-hidden="true"] + span')?.textContent).toBe('1.234')
  expect(frames).not.toHaveBeenCalled()
})
