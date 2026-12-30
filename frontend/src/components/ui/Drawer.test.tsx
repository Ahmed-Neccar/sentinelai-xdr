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

it('keeps focus and uses the latest close handler after switching language', () => {
  const initial = vi.fn()
  const latest = vi.fn()
  const view = render(<Drawer title="Record" closeLabel="Close" onClose={initial}><button>OK</button></Drawer>)
  const action = screen.getByText('OK')
  action.focus()
  view.rerender(<Drawer title="Kayıt" closeLabel="Kapat" onClose={latest}><button>OK</button></Drawer>)
  expect(document.activeElement).toBe(action)
  expect(screen.getByRole('button', {name:'Kapat'})).toBeTruthy()
  fireEvent.keyDown(action, {key:'Escape'})
  expect(initial).not.toHaveBeenCalled()
  expect(latest).toHaveBeenCalledTimes(1)
  view.unmount()
})

it.each([false, true])('wraps around the actual last stop when native details is open=%s', open => {
  const view = render(<Drawer title="Case" closeLabel="Close" onClose={vi.fn()}>
    <button type="button">Visible</button>
    <details open={open}>
      <summary>More evidence</summary>
      <button type="button">Evidence source</button>
      <button tabIndex={-1}>Programmatic focus only</button>
    </details>
    <div style={{display:'none'}}><button>Unavailable</button></div>
    <button style={{visibility:'hidden'}}>Invisible</button>
    <div ref={node=>node?.setAttribute('inert','')}><button>Inert</button></div>
  </Drawer>)
  try {
    const first = screen.getByRole('button', {name:'Close'})
    const last = open ? screen.getByRole('button', {name:'Evidence source'}) : screen.getByText('More evidence')
    expect(document.activeElement).toBe(first)
    expect(fireEvent.keyDown(first, {key:'Tab',shiftKey:true})).toBe(false)
    expect(document.activeElement).toBe(last)
    expect(fireEvent.keyDown(last, {key:'Tab'})).toBe(false)
    expect(document.activeElement).toBe(first)
  } finally { view.unmount() }
})
