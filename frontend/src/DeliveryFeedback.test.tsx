import { render, screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import { DeliveryFeedback } from './Notifications'

it('announces delivery changes in one persistent region without showing stale outcomes', () => {
  const view = (pending: boolean, result?: string) =>
    <DeliveryFeedback language="en" pending={pending} result={result}/>
  const { rerender, unmount } = render(view(false))
  const region = screen.getByRole('status')
  expect(region.textContent).toBe('')
  rerender(view(true, 'Test message failed: stale'))
  expect(region.textContent).toMatch(/queued/)
  expect(region.textContent).not.toContain('stale')
  rerender(view(false, 'Test message delivered.'))
  expect(region.firstElementChild?.getAttribute('data-state')).toBe('success')
  rerender(view(false, 'Test message failed: synthetic'))
  expect(screen.getByRole('status')).toBe(region)
  expect(region.textContent).toBe('Test message failed: synthetic')
  expect(region.firstElementChild?.getAttribute('data-state')).toBe('error')
  unmount()
})
