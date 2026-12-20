import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import SourcePreview from './SourcePreview'

afterEach(cleanup)

it.each([['aws_cloudtrail','eventName'], ['azure_activity','operationName'], ['entra_signin','createdDateTime']])('renders a sample for %s', (provider, field) => {
  const { container, rerender } = render(<SourcePreview provider={provider} language="tr" />)
  expect(screen.getByText('Örnek kaydı önizle')).toBeTruthy()
  expect(JSON.parse(container.querySelector('pre')!.textContent!)).toHaveProperty(field)
  rerender(<SourcePreview provider={provider} language="en" />)
  expect(screen.getByText('Preview sample record')).toBeTruthy()
})

it('never echoes an unknown provider', () => {
  const { container } = render(<SourcePreview provider="unknown" language="en" />)
  expect(container.innerHTML).toBe('')
})
