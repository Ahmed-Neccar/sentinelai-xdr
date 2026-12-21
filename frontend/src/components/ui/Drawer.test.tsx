// @vitest-environment jsdom
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import Drawer from './Drawer'

vi.mock('../../design/motion', () => ({ prefersReducedMotion: () => true }))

it('wraps focus in both directions past hidden inputs and restores focus after Escape', () => {
  const opener = document.body.appendChild(document.createElement('button'))
  opener.focus()
  const onClose = vi.fn()
  const view = render(
    <Drawer title="Example" closeLabel="Close" onClose={onClose}>
      <button type="button">Save</button>
      <input type="hidden" />
      <input type="hidden" tabIndex={0} />
    </Drawer>,
  )
  try {
    const first = screen.getByRole('button', { name: 'Close' })
    const last = screen.getByRole('button', { name: 'Save' })
    expect(document.activeElement).toBe(first)
    last.focus()
    expect(fireEvent.keyDown(last, { key: 'Tab' })).toBe(false)
    expect(document.activeElement).toBe(first)
    expect(fireEvent.keyDown(first, { key: 'Tab', shiftKey: true })).toBe(false)
    expect(document.activeElement).toBe(last)
    expect(onClose).not.toHaveBeenCalled()
    fireEvent.keyDown(last, { key: 'Escape' })
    expect(onClose).toHaveBeenCalledTimes(1)
  } finally {
    view.unmount()
    const restored = document.activeElement
    opener.remove()
    expect(restored).toBe(opener)
  }
})
