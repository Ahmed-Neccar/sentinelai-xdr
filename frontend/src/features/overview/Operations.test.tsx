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

it.each([
  ['en', 'Service readiness partially verified. Redis status missing.'],
  ['tr', 'Hizmet durumu kısmen doğrulandı. Redis bilgisi eksik.'],
] as const)('does not claim ready for missing or null Redis status in %s', (language, expected) => {
  const missing = {status:'ready',database:true} as import('./Operations').Readiness
  const {rerender} = render(<Operations language={language} stale={false} readiness={missing}/>)
  expect(screen.getByText(expected)).toBeTruthy()
  rerender(<Operations language={language} stale={false} readiness={{...missing, redis:null} as unknown as import('./Operations').Readiness}/>)
  expect(screen.getByText(expected)).toBeTruthy()
  rerender(<Operations language={language} stale={false} readiness={{...missing,redis:true}}/>)
  expect(screen.getByText(language==='tr'?'Hazır':'Ready')).toBeTruthy()
  rerender(<Operations language={language} stale={false} readiness={{...missing,redis:false}}/>)
  expect(screen.getByText(language==='tr'?'Redis kullanılamıyor':'Redis unavailable')).toBeTruthy()
})

it.each([
  ['en', 'Redis not configured', 'Ready', 'Redis unavailable'],
  ['tr', 'Redis yapılandırılmadı', 'Hazır', 'Redis kullanılamıyor'],
] as const)('distinguishes an unused broker from verified success or failure in %s',
  (language, absent, ready, unavailable) => {
    const initial = {status:'ready', database:true, redis:null, redis_configured:false}
    const {rerender} = render(<Operations language={language} stale={false} readiness={initial}/>)
    expect(screen.getByText(absent)).toBeTruthy()
    expect(screen.queryByText(ready)).toBeNull()
    expect(screen.queryByText(unavailable)).toBeNull()
    rerender(<Operations language={language} stale={false}
      readiness={{...initial,redis_configured:true,redis:false}}/>)
    expect(screen.getByText(unavailable)).toBeTruthy()
    rerender(<Operations language={language} stale={false}
      readiness={{...initial,redis_configured:true,redis:true}}/>)
    expect(screen.getByText(ready)).toBeTruthy()
  })
