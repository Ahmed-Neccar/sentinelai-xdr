// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import Modal from './Modal'

afterEach(cleanup)

it.each([
  ['disabled', <input disabled />],
  ['hidden type', <input type="hidden" />],
  ['hidden ancestor', <div hidden><input /></div>],
  ['CSS hidden', <textarea style={{ visibility: 'hidden' }} />],
])('skips a %s field and focuses the first available field', (_, field) => {
  render(
    <Modal title="Edit" closeLabel="Close" onClose={() => {}}>
      {field}
      <select aria-label="Choice" />
      <input />
    </Modal>,
  )
  expect(document.activeElement).toBe(screen.getByRole('combobox'))
})

it('focuses Close when no field is available', () => {
  render(
    <Modal title="Edit" closeLabel="Close" onClose={() => {}}>
      <input disabled />
      <textarea hidden />
    </Modal>,
  )
  expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close' }))
})

it('wraps Tab in both directions past unavailable trailing controls', () => {
  render(
    <Modal title="Edit" closeLabel="Close" onClose={() => {}}>
      <input aria-label="Name" />
      <button tabIndex={-1}>Skip</button>
      <fieldset disabled><button>Disabled</button></fieldset>
      <button hidden>Hidden</button>
    </Modal>,
  )
  const last = screen.getByRole('textbox')
  const first = screen.getByRole('button', { name: 'Close' })
  expect(document.activeElement).toBe(last)
  expect(fireEvent.keyDown(last, { key: 'Tab' })).toBe(false)
  expect(document.activeElement).toBe(first)
  expect(fireEvent.keyDown(first, { key: 'Tab', shiftKey: true })).toBe(false)
  expect(document.activeElement).toBe(last)
})

it.each([
  { shiftKey: false, target: 'Close' },
  { shiftKey: true, target: 'Save' },
])('returns outside focus to $target on Tab with shiftKey=$shiftKey', ({ shiftKey, target }) => {
  render(<button>Outside</button>)
  render(
    <Modal title="Edit" closeLabel="Close" onClose={() => {}}>
      <button>Save</button>
      <button disabled>Unavailable</button>
    </Modal>,
  )
  const outside = screen.getByRole('button', { name: 'Outside' })
  outside.focus()
  expect(document.activeElement).toBe(outside)
  expect(fireEvent.keyDown(outside, { key: 'Tab', shiftKey })).toBe(false)
  expect(document.activeElement).toBe(screen.getByRole('button', { name: target }))
})

it('keeps focus inside a busy dialog without available controls and restores the opener', () => {
  render(<button>Open</button>)
  const opener = screen.getByRole('button', { name: 'Open' })
  opener.focus()
  const modal = (busy: boolean) => (
    <Modal title="Edit" closeLabel="Close" onClose={() => {}} busy={busy}>
      <input disabled={busy} />
    </Modal>
  )
  const { rerender, unmount } = render(modal(false))
  expect(document.activeElement).toBe(screen.getByRole('textbox'))
  rerender(modal(true))
  const dialog = screen.getByRole('dialog')
  expect(dialog.tabIndex).toBe(-1)
  expect(document.activeElement).toBe(dialog)
  for (const shiftKey of [false, true]) {
    expect(fireEvent.keyDown(dialog, { key: 'Tab', shiftKey })).toBe(false)
    expect(document.activeElement).toBe(dialog)
  }
  unmount()
  expect(document.activeElement).toBe(opener)
})
