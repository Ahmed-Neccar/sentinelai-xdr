import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import ResponseLifecycle, { OfflineLock } from './ResponseLifecycle'

afterEach(cleanup)

it.each([
  ['en', 'Response action progress', 'Rejected before it was approved', 'The target sensor is offline. Actions are locked until it reports again.'],
  ['tr', 'Müdahale eyleminin ilerleyişi', 'Onaylanmadan reddedildi', 'Hedef sensör çevrimdışı. Yeniden bildirim yapana kadar eylemler kilitli.'],
] as const)('explains the offline lock and shows rejection feedback in %s', (language, label, rejection, lock) => {
  const view = render(<OfflineLock language={language} />)
  expect(screen.getByRole('alert').textContent?.trim()).toBe(lock)
  view.rerender(<ResponseLifecycle language={language} action={{ status: 'proposed' }} />)
  const steps = screen.getByRole('list', { name: label })
  expect(steps.querySelector('[aria-current="step"]')).toBe(steps.firstElementChild)
  view.rerender(<ResponseLifecycle language={language} action={{ status: 'rejected' }} />)
  expect(screen.getByText(rejection)).toBeTruthy()
})

// #36 known defect. Remove .fails when the terminal step no longer exposes a current item.
it.fails.each(['en', 'tr'] as const)('clears the active step after rejection in %s', language => {
  render(<ResponseLifecycle language={language} action={{ status: 'rejected' }} />)
  expect(screen.getByRole('list').querySelector('[aria-current]')).toBeNull()
})
