// @vitest-environment jsdom
import { fireEvent, render, screen } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import MlStatus from './MlStatus'

it('retries and distinguishes runtime from synthetic quality', async () => {
  const request = vi.fn().mockRejectedValueOnce(new Error()).mockResolvedValue({
    status: 'disabled', benchmark: { periods: { test: { entities: 1000 } },
      methods: { forest: { precision: .11, recall: .05, f1: .069, fpr: .035, fp: 32 } } },
  })
  render(<MlStatus language="en" apiRequest={request} />)
  await screen.findByText('Status unavailable')
  fireEvent.click(screen.getByRole('button'))
  await screen.findByText('disabled')
  expect(request).toHaveBeenCalledWith('/ml/status')
  expect(screen.getByText(/False positives 32/)).toBeTruthy()
  expect(screen.getByText(/No production approval/)).toBeTruthy()
})
