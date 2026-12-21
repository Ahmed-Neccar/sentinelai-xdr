// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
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
