import { useState } from 'react'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { detections, type DetectionDetail } from '../../services/detections'
import ForensicDrawer from './ForensicDrawer'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

function Findings({ language }: { language: 'en' | 'tr' }) {
  const [id, select] = useState('')
  return <>
    {['first', 'second'].map(key => <button key={key} onClick={() => select(key)}>{key}</button>)}
    {id && <ForensicDrawer finding={{ id }} language={language} close={() => select('')} />}
  </>
}

it.each([
  ['en', 'Successful sign-in', 'No events are linked to this finding.', 'Close'],
  ['tr', 'Başarılı oturum açma', 'Bu bulguya bağlı olay yok.', 'Kapat'],
] as const)('opens the selected evidence and returns focus in %s', async (language, event, empty, close) => {
  vi.stubGlobal('matchMedia', () => ({ matches: true }))
  const detail: DetectionDetail = {
    id: 'second', title: 'Example', severity: 'low', status: 'open', created_at: '2026-01-01T00:00:00Z',
    evidence: { count: 3 },
    evidence_events: [{ id: 'one', event_type: 'auth.success', event_time: '2026-01-01T00:00:00Z', attributes: {} }],
  }
  const get = vi.spyOn(detections, 'get').mockResolvedValueOnce(detail)
    .mockResolvedValueOnce({ ...detail, evidence_events: [] })
  render(<Findings language={language} />)
  const trigger = screen.getByText('second')
  trigger.focus()
  fireEvent.click(trigger)
  expect(await screen.findByText('count')).toBeTruthy()
  expect(get).toHaveBeenCalledWith('second')
  expect(document.activeElement).toBe(screen.getByRole('button', { name: close }))
  fireEvent.keyDown(screen.getAllByRole('tab')[0], { key: 'ArrowRight' })
  expect(await screen.findByText(event)).toBeTruthy()
  await waitFor(() => expect(document.activeElement).toBe(screen.getAllByRole('tab')[1]))
  fireEvent.keyDown(document, { key: 'Escape' })
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(document.activeElement).toBe(trigger)
  fireEvent.click(trigger)
  fireEvent.click((await screen.findAllByRole('tab'))[1])
  expect(screen.getByRole('status').textContent).toBe(empty)
  fireEvent.click(screen.getByRole('button', { name: close }))
  expect(document.activeElement).toBe(trigger)
})
