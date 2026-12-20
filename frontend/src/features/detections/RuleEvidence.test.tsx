import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import { RuleEvidence } from './RuleEvidence'

afterEach(cleanup)

it.each([
  ['en', 'No extra evidence was recorded.'],
  ['tr', 'Ek kanıt kaydedilmedi.'],
] as const)('announces missing and identifier-only evidence in %s', (language, message) => {
  const view = render(<RuleEvidence language={language} />)
  expect(screen.getByRole('status').textContent).toBe(message)
  view.rerender(<RuleEvidence language={language} evidence={{ event_ids: ['example'] }} />)
  expect(screen.getByRole('status').textContent).toBe(message)
  view.rerender(<RuleEvidence language={language} evidence={{ host_id: 'example', event_count: 0 }} />)
  expect(screen.queryByRole('status')).toBeNull()
  expect(screen.queryByText('example')).toBeNull()
  expect(screen.getByText('event count')).toBeTruthy()
  expect(screen.getByText('0')).toBeTruthy()
})
