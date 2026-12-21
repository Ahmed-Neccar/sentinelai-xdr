// @vitest-environment jsdom
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import Drawer from './Drawer'

vi.mock('../../design/motion', () => ({ prefersReducedMotion: () => true }))

it('wraps focus in both directions past hidden inputs, buttons and descendants and restores focus after Escape', () => {
  const opener = document.body.appendChild(document.createElement('button'))
  opener.focus()
  const onClose = vi.fn()
  const view = render(
    <Drawer title="Example" closeLabel="Close" onClose={onClose}>
      <button type="button">Save</button>
      <input type="hidden" />
      <input type="hidden" tabIndex={0} />
      <button type="button" hidden>Delete</button>
      <div hidden><span><input aria-label="Private note" /></span></div>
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

it('names each dialog from its own visible text or JSX heading', () => {
  const view = render(
    <>
      <Drawer title="Overview" closeLabel="Close" onClose={vi.fn()}>First</Drawer>
      <Drawer title={<span>Alert <strong>details</strong></span>} closeLabel="Close" onClose={vi.fn()}>Second</Drawer>
    </>,
  )
  try {
    for (const name of ['Overview', 'Alert details']) {
      const dialog = screen.getByRole('dialog', { name })
      const heading = screen.getByRole('heading', { level: 2, name })
      expect(heading.id).toBeTruthy()
      expect(dialog.getAttribute('aria-labelledby')).toBe(heading.id)
    }
  } finally {
    view.unmount()
  }
})
