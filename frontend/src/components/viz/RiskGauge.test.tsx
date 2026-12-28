// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import RiskGauge from './RiskGauge'

const { kill, fromTo } = vi.hoisted(() => {
  const kill = vi.fn()
  return { kill, fromTo: vi.fn(() => ({ kill })) }
})
vi.mock('gsap', () => ({ default: { fromTo } }))

beforeEach(() => {
  vi.clearAllMocks()
  vi.stubGlobal('matchMedia', () => ({ matches: true }))
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

it.each([
  [42.6, 42.6],
  [0, 0],
  [100, 100],
  [-5, 0],
  [120, 100],
  [NaN, 0],
  [Infinity, 0],
  [-Infinity, 0],
])('exposes the normalized risk for %s', (value, now) => {
  render(<RiskGauge value={value} />)
  const meter = screen.getByRole('meter', { name: 'Risk', value: { min: 0, max: 100, now } })
  expect(meter.querySelector('b')?.textContent).toBe(String(Math.round(now)))
})

it('keeps the custom name when the value changes', () => {
  const { rerender } = render(<RiskGauge label="Host risk" value={20} />)
  const meter = screen.getByRole('meter', { name: 'Host risk', value: { now: 20 } })
  rerender(<RiskGauge label="Host risk" value={75} />)
  expect(screen.getByRole('meter', { name: 'Host risk', value: { now: 75 } })).toBe(meter)
})

it('stops an active tween at the requested risk when reduced motion starts', () => {
  const media = Object.assign(new EventTarget(), { matches: false })
  const remove = vi.spyOn(media, 'removeEventListener')
  const add = vi.spyOn(media, 'addEventListener')
  const matchMedia = vi.fn(() => media)
  vi.stubGlobal('matchMedia', matchMedia)
  const { rerender, unmount } = render(<RiskGauge value={75} />)
  expect(matchMedia).toHaveBeenCalledWith('(prefers-reduced-motion: reduce)')
  expect(fromTo).toHaveBeenCalledTimes(1)
  const arc = screen.getByRole('meter').querySelector('circle:last-child') as SVGCircleElement
  media.matches = true
  media.dispatchEvent(Object.assign(new Event('change'), { matches: true }))
  expect(kill).toHaveBeenCalledTimes(1)
  expect(Number(arc.style.strokeDashoffset)).toBeCloseTo(2 * Math.PI * 52 * 0.75 * 0.25)
  expect(screen.getByRole('meter', { value: { now: 75 } })).toBeTruthy()

  media.matches = false
  rerender(<RiskGauge value={40} />)
  expect(fromTo).toHaveBeenCalledTimes(2)
  const listener = add.mock.calls[1][1]
  remove.mockClear()
  kill.mockClear()
  unmount()
  expect(remove).toHaveBeenCalledWith('change', listener)
  expect(kill).toHaveBeenCalledTimes(1)
  media.dispatchEvent(Object.assign(new Event('change'), { matches: true }))
  expect(kill).toHaveBeenCalledTimes(1)
})

it('continues from the visible arc during a rapid update', () => {
  vi.stubGlobal('matchMedia', () => ({ matches: false }))
  const { rerender } = render(<RiskGauge value={60} />)
  const arc = screen.getByRole('meter').querySelector('circle:last-child') as SVGCircleElement
  arc.style.strokeDashoffset = '144'
  rerender(<RiskGauge value={85} />)
  expect(kill).toHaveBeenCalledOnce()
  expect(fromTo).toHaveBeenLastCalledWith(arc, { strokeDashoffset: '144' }, expect.anything())
})


it.each([
  [20, '#10B981'], [40, '#F59E0B'], [60, '#F97316'], [80, '#F43F5E'],
] as const)('uses theme text for readable number while preserving severity arc (%s)', (value, hue) => {
  render(<RiskGauge value={value} label="Risk index" />)
  const meter = screen.getByRole('meter', {name: 'Risk index', value: {now: value}})
  const number = meter.querySelector('figcaption b')
  expect(number?.textContent).toBe(String(value))
  expect(number?.getAttribute('style')).toContain('var(--prism-text)')
  expect(meter.querySelector('circle:last-child')?.getAttribute('stroke')).toBe(hue)
})
