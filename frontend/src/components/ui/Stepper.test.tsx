import { cleanup, render, screen, within } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import { startAutoTranslate } from '../../autoTranslate'
import Stepper from './Stepper'

afterEach(cleanup)

const steps = ['Alpha', 'Beta', 'Gamma'].map(label => ({ key: label, label }))

it('marks only the active step as current until it fails', () => {
  const props = { steps, label: 'Progress', currentIndex: 1 }
  const { rerender } = render(<Stepper {...props} />)
  const list = screen.getByRole('list', { name: 'Progress' })
  const [done, active, pending] = within(list).getAllByRole('listitem')
  expect(within(done).getByText('Completed')).toBeTruthy()
  expect(Array.from(list.querySelectorAll('[aria-current]'))).toEqual([active])
  expect(active.getAttribute('aria-current')).toBe('step')

  rerender(<Stepper {...props} failedAt={1} />)
  expect(list.querySelector('[aria-current]')).toBeNull()
  expect(within(active).getByText('Failed')).toBeTruthy()
  expect(within(pending).queryByText(/Completed|Failed/)).toBeNull()
  for (const item of [done, active]) {
    expect(item.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true')
  }
})

it('translates both status messages into Turkish', async () => {
  render(<Stepper steps={steps} label="Progress" currentIndex={1} failedAt={1} />)
  const stop = startAutoTranslate('tr')
  try {
    const [done, failed] = screen.getAllByRole('listitem')
    expect(await within(done).findByText('Tamamlandı')).toBeTruthy()
    expect(await within(failed).findByText('Başarısız')).toBeTruthy()
  } finally {
    stop()
  }
})
