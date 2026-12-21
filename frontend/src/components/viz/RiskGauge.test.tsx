// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import RiskGauge from './RiskGauge'

vi.mock('../../design/motion', () => ({ prefersReducedMotion: () => true }))

afterEach(cleanup)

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
