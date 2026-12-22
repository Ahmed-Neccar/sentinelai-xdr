// @vitest-environment jsdom
import { renderHook } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { useScopedLenis } from './useScopedLenis'

const destroy = vi.hoisted(() => vi.fn())
vi.mock('lenis', () => ({ default: class { destroy = destroy } }))
afterEach(() => vi.unstubAllGlobals())

it('switches to native scroll immediately and removes the listener on unmount', () => {
  const media = Object.assign(new EventTarget(), { matches: false })
  vi.stubGlobal('matchMedia', () => media)
  const wrapper = { current: document.createElement('div') }
  const inner = { current: document.createElement('article') }
  const { unmount } = renderHook(() => useScopedLenis(wrapper, inner))
  media.matches = true
  media.dispatchEvent(new Event('change'))
  expect(destroy).toHaveBeenCalledTimes(1)
  media.matches = false
  media.dispatchEvent(new Event('change'))
  unmount()
  expect(destroy).toHaveBeenCalledTimes(2)
  media.dispatchEvent(new Event('change'))
  expect(destroy).toHaveBeenCalledTimes(2)
})
