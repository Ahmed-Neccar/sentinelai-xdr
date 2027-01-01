import { fireEvent, render, screen, act, cleanup, within } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { translate } from '../../i18n'
import BentoOverview from './BentoOverview'

vi.mock('../../SystemHealth', () => ({ default: () => null }))

afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers() })

it('announces loading until the summary arrives', async () => {
  let resolveSummary!: (response: Response) => void
  const summary = new Promise<Response>(resolve => { resolveSummary = resolve })
  vi.stubGlobal('fetch', vi.fn((url: string) =>
    url.endsWith('/dashboard/summary') ? summary : new Promise<Response>(() => {})
  ))
  render(<BentoOverview language="en" setSection={vi.fn()} setError={vi.fn()}/>)
  const message = 'Loading workspace data…'
  expect(screen.getByRole('status').textContent).toBe(message)

  await act(async () => { resolveSummary(Response.json({ ingestion: { queued: 17 } })) })
  expect(screen.getByText('17')).toBeTruthy()
  expect(screen.queryByRole('status')).toBeNull()
  expect(screen.queryByText(message)).toBeNull()
})

it('shows the summary despite hanging panels and cancels each generation', async () => {
  vi.useFakeTimers()
  const signals: AbortSignal[] = []
  let queued = 17
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    signals.push(init.signal!)
    if (url.endsWith('/dashboard/summary')) return Response.json({ingestion:{queued}})
    if (url.endsWith('/ready')) return Response.json({status:'ready',database:true,redis:true})
    return new Promise<Response>(() => {})
  }))
  const {unmount} = render(<BentoOverview language="en" setSection={vi.fn()} setError={vi.fn()}/>)
  await act(async () => { await vi.advanceTimersByTimeAsync(0) })
  expect(screen.getByText('17')).toBeTruthy()
  expect(signals).toHaveLength(5)
  queued = 19
  await act(async () => { await vi.advanceTimersByTimeAsync(15000) })
  expect(screen.getByText('19')).toBeTruthy()
  expect(signals.slice(0,5).every(s => s.aborted)).toBe(true)
  unmount()
  expect(signals.every(s => s.aborted)).toBe(true)
})

it('keeps the last summary on failure and clears the warning after recovery', async () => {
  vi.useFakeTimers()
  const setError = vi.fn()
  let attempt = 0
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.endsWith('/dashboard/summary')) {
      if (++attempt === 2) throw new Error('Summary unavailable')
      return Response.json({ingestion:{queued:attempt === 1 ? 17 : 19}})
    }
    if (url.endsWith('/ready')) return Response.json({status:'ready',database:true,redis:true})
    return Response.json(url.includes('/sessions') ? [] : {items:[]})
  }))
  render(<BentoOverview language="en" setSection={vi.fn()} setError={setError}/>)
  await act(async () => { await vi.advanceTimersByTimeAsync(0) })
  expect(screen.getByText('17')).toBeTruthy()
  await act(async () => { await vi.advanceTimersByTimeAsync(15000) })
  expect(setError).toHaveBeenCalledWith('Summary unavailable')
  expect(screen.getByRole('alert').textContent).toContain('Refresh failed')
  expect(screen.getByText('17')).toBeTruthy()
  await act(async () => { await vi.advanceTimersByTimeAsync(15000) })
  expect(screen.queryByRole('alert')).toBeNull()
  expect(screen.getByText('19')).toBeTruthy()
})

it('keeps View all outside the findings heading and nests severity headings one level below', async () => {
  const items = ['high', 'low'].map(severity => ({
    id: severity, title: severity, severity, created_at: '2025-01-01T00:00:00Z',
  }))
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.includes('/detections?')) return Response.json({ items })
    if (url.endsWith('/dashboard/summary')) return Response.json({})
    return new Promise<Response>(() => {})
  }))
  render(<BentoOverview language="en" setSection={vi.fn()} setError={vi.fn()} />)
  const panel = within(await screen.findByRole('region', { name: 'Categorised findings' }))
  const heading = panel.getByRole('heading', { level: 2, name: 'Categorised findings' })
  const button = panel.getByRole('button', { name: 'View all' })
  expect(heading.contains(button)).toBe(false)
  expect(button.tabIndex).toBe(0)
  expect(await panel.findByRole('heading', { level: 3, name: /high/i })).toBeTruthy()
  expect(panel.getByRole('heading', { level: 3, name: /low/i })).toBeTruthy()
})
it('returns from investigation to the expanded overview finding on Escape', async () => {
  const finding = { id: 'demo', severity: 'high', title: 'Synthetic event', created_at: '2025-01-01T00:00:00Z' }
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.includes('/detections?')) return Response.json({ items: [finding] })
    if (url.endsWith('/dashboard/summary')) return Response.json({})
    return new Promise<Response>(() => {})
  }))
  const setSection = vi.fn()
  const hash = location.hash
  render(<BentoOverview language="en" setSection={setSection} setError={vi.fn()} />)
  const row = await screen.findByRole('button', { name: /Synthetic event.*high/i })
  fireEvent.click(row)
  const investigate = screen.getByRole('button', { name: 'Investigate in detail' })
  fireEvent.click(investigate)
  const dialog = screen.getByRole('dialog', { name: finding.title })
  expect(dialog.contains(document.activeElement)).toBe(true)
  fireEvent.keyDown(document.activeElement!, { key: 'Escape' })
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(document.activeElement).toBe(investigate)
  expect(row.getAttribute('aria-expanded')).toBe('true')
  expect(location.hash).toBe(hash)
  expect(setSection).not.toHaveBeenCalled()
})

it.each([
  ['en', '1,234', '5,678'],
  ['tr', '1.234', '5.678'],
] as const)('describes metric buttons in %s after refresh', async (language, initial, updated) => {
  vi.useFakeTimers()
  let count = 1234
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.endsWith('/dashboard/summary')) return Response.json({ detection_count: count, open_cases: 42 })
    if (url.includes('/ingest/live/sessions')) return Response.json([]) // confirmed empty, not loading
    return new Promise<Response>(() => {})
  }))
  const setSection = vi.fn()
  render(<BentoOverview language={language} setSection={setSection} setError={vi.fn()} />)
  await act(async () => { await vi.advanceTimersByTimeAsync(0) })
  const button = (label: string, description: string) => screen.getByRole('button', {
    name: `${translate(label, language)}: ${translate('open', language)}`, description,
  })
  const findings = button('Findings to review', initial)
  fireEvent.click(findings)
  expect(setSection).toHaveBeenCalledWith('Detections')
  fireEvent.click(button('Open cases', '42'))
  expect(setSection).toHaveBeenCalledWith('Cases')
  fireEvent.click(button('Sensors reporting', '0'))
  expect(setSection).toHaveBeenCalledWith('Sensors')
  count = 5678
  await act(async () => { await vi.advanceTimersByTimeAsync(15000) })
  expect(button('Findings to review', updated)).toBe(findings)
})

it('keeps the last consistent summary when the severity sum disagrees, then accepts zero', async () => {
  vi.useFakeTimers()
  let index = 0
  vi.stubGlobal('fetch', vi.fn(async (url:string) => {
    if (url.endsWith('/dashboard/summary')) {
      const detection_count = [13, 77, 0][index++]
      return Response.json({event_count:5, open_cases:1, detection_count,
        severity_distribution:detection_count ? {low:13} : {}})
    }
    if (url.endsWith('/ready')) return Response.json({status:'ready', database:true, redis:true})
    return Response.json(url.includes('/sessions') ? [] : {items:[]})
  }))
  render(<BentoOverview language="en" setSection={vi.fn()} setError={vi.fn()}/>)
  await act(async () => {await vi.advanceTimersByTimeAsync(0)})
  expect(screen.getByText(/Findings · 13/)).toBeTruthy()
  await act(async () => {await vi.advanceTimersByTimeAsync(15000)})
  expect(screen.queryByText(/Findings · 77/)).toBeNull()
  expect(screen.getByText('Current summary unavailable.')).toBeTruthy()
  expect(screen.getByText('13')).toBeTruthy()
  await act(async () => {await vi.advanceTimersByTimeAsync(15000)})
  expect(screen.getByText(/Findings · 0/)).toBeTruthy()
})
