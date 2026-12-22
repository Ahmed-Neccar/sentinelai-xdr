// @vitest-environment jsdom
import { cleanup, render } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import Spotlight from './Spotlight'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

it('samples the last pointer once per frame and stops immediately on preference changes', () => {
  const media = Object.assign(new EventTarget(), { matches: false })
  const frames = vi.fn<Window['requestAnimationFrame']>(() => 7)
  const cancel = vi.fn()
  vi.stubGlobal('matchMedia', () => media)
  vi.stubGlobal('requestAnimationFrame', frames)
  vi.stubGlobal('cancelAnimationFrame', cancel)
  const { getByText, unmount } = render(<Spotlight>Risk</Spotlight>)
  const card = getByText('Risk')
  const measure = vi.spyOn(card, 'getBoundingClientRect')
  const move = (clientX: number, pointerType = 'mouse') =>
    card.dispatchEvent(Object.assign(new MouseEvent('pointermove', { clientX }), { pointerType }))
  move(1, 'touch')
  expect(frames).not.toHaveBeenCalled()
  for (let i = 0; i < 100; i++) move(i)
  expect(frames).toHaveBeenCalledTimes(1)
  expect(measure).not.toHaveBeenCalled()
  frames.mock.calls[0][0](16)
  expect(measure).toHaveBeenCalledTimes(1)
  expect(card.style.getPropertyValue('--mx')).toBe('99px')
  move(100)
  media.matches = true
  media.dispatchEvent(new Event('change'))
  expect(cancel).toHaveBeenCalledWith(7)
  expect(card.style.getPropertyValue('--mx')).toBe('')
  move(101)
  expect(frames).toHaveBeenCalledTimes(2)
  media.matches = false
  media.dispatchEvent(new Event('change'))
  move(102)
  expect(frames).toHaveBeenCalledTimes(3)
  unmount()
  expect(cancel).toHaveBeenCalledTimes(2)
})
