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

it('finishes on reduced motion and resumes from the settled target on the next update', () => {
  const media = Object.assign(new EventTarget(), { matches: false })
  const add = vi.spyOn(media, 'addEventListener')
  const remove = vi.spyOn(media, 'removeEventListener')
  vi.stubGlobal('matchMedia', () => media)
  const change = (matches: boolean) => act(() => {
    media.matches = matches
    media.dispatchEvent(Object.assign(new Event('change'), { matches }))
  })
  vi.spyOn(performance, 'now').mockReturnValue(0)
  let id = 0
  const frames = vi.fn<Window['requestAnimationFrame']>(() => ++id)
  const cancel = vi.fn()
  vi.stubGlobal('requestAnimationFrame', frames)
  vi.stubGlobal('cancelAnimationFrame', cancel)
  const { container, rerender, unmount } = render(<CountUp value={800} duration={100} />)
  const check = (shown: string, target: string) => {
    expect(container.querySelector('[aria-hidden="true"]')?.textContent).toBe(shown)
    expect(container.querySelector('[aria-hidden="true"] + span')?.textContent).toBe(target)
  }
  act(() => frames.mock.calls[0][0](50))
  check('700', '800')
  change(true)
  expect(cancel).toHaveBeenCalledWith(2)
  check('800', '800')
  change(false)
  expect(frames).toHaveBeenCalledTimes(2)
  rerender(<CountUp value={1600} duration={100} />)
  expect(remove).toHaveBeenCalledWith('change', add.mock.calls[0][1])
  act(() => frames.mock.calls[2][0](0))
  check('800', '1,600')
  act(() => frames.mock.calls[3][0](50))
  check('1,500', '1,600')
  unmount()
  expect(remove).toHaveBeenCalledWith('change', add.mock.calls[1][1])
  expect(cancel).toHaveBeenCalledWith(5)
})
