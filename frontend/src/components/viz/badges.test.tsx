// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import { MitreBadge } from './badges'

afterEach(cleanup)

it('exposes the reason on activation and keeps focus when Escape closes it', () => {
  render(<MitreBadge item={{ id: 'T0000', justification: 'Synthetic reason' }} />)
  const button = screen.getByRole('button', { name: 'T0000', expanded: false })
  const reason = screen.getByText('MITRE ATT&CK: Synthetic reason')
  expect(reason.hidden).toBe(true)
  button.focus()
  // jsdom requires dispatching the click produced by native keyboard activation.
  fireEvent.click(button, { detail: 0 })
  expect(reason.hidden).toBe(false)
  expect(screen.getByRole('button', {
    expanded: true, description: 'MITRE ATT&CK: Synthetic reason',
  })).toBe(button)
  fireEvent.keyDown(button, { key: 'Escape' })
  expect(document.activeElement).toBe(button)
  expect(reason.hidden).toBe(true)
  expect(screen.getByRole('button', { expanded: false, description: '' })).toBe(button)
  fireEvent.click(button)
  fireEvent.click(button)
  expect(reason.hidden).toBe(true)
})

it('keeps badges without a reason outside the tab order', () => {
  render(<><MitreBadge item="T0001" /><MitreBadge item={{ id: 'T0002', justification: '  ' }} /></>)
  expect(screen.queryByRole('button')).toBeNull()
  for (const label of ['T0001', 'T0002']) {
    expect(screen.getByText(label).tabIndex).toBe(-1)
  }
})
