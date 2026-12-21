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
