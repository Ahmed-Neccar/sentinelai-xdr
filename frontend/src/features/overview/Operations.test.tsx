import { render, screen, cleanup } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import { Operations, duration } from './Operations'

afterEach(cleanup)
const start = '2026-01-01T00:00:00Z'
const end = '2026-01-01T00:03:00Z'

it('distinguishes missing data, skew and zero delay', () => {
  expect(duration(null,end)).toBe('—')
  expect(duration(end,start)).toBe('Clock skew')
  expect(duration(start,start)).toBe('0 s')
  expect(duration(start,end,true)).toBe('3 dk')
})

it('reports degraded readiness separately from stale queue data', () => {
  const {rerender} = render(<Operations language="en" generated={end} stale
    data={{queued:17, oldest_queued_at:start, latest_event_at:start, latest_ingested_at:start}}
    readiness={{status:'ready',database:true,redis:false}}/>)
  expect(screen.getByRole('alert').textContent).toContain('Refresh failed')
  expect(screen.getByText('Redis unavailable')).toBeTruthy()
  expect(screen.getByText(/Oldest wait/).textContent).toContain('3 min')
  rerender(<Operations language="tr" stale={false} readiness={null}/>)
  expect(screen.getByText('Hizmet durumu henüz doğrulanmadı.')).toBeTruthy()
  expect(screen.queryByRole('alert')).toBeNull()
})
