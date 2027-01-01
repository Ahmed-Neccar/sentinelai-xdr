import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import AuditSinks from './AuditSinks'

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

describe('AuditSinks', () => {
  it('lists destinations with their state and never shows the address', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(json([
      { id: 'a', name: 'Splunk', enabled: true, last_seq: 10, behind: 3, last_success_at: '2026-11-15T10:00:00Z', last_error: null, failures: 0 },
      { id: 'b', name: 'Archive', enabled: true, last_seq: 5, behind: 40, last_success_at: null, last_error: 'Destination timed out', failures: 2 },
    ])))
    render(<AuditSinks language="en" setError={vi.fn()} />)
    await waitFor(() => expect(screen.getByText('Splunk')).toBeTruthy())
    expect(screen.getByText('3 records waiting')).toBeTruthy()
    expect(screen.getByText('Failing')).toBeTruthy()
    expect(screen.getByText('Destination timed out')).toBeTruthy()
  })

  it('adds a destination with the typed address and the replay choice', async () => {
    const fetchMock = vi.fn().mockImplementation(async (_url: string, init?: RequestInit) => (init?.method === 'POST' ? json({ id: 'c' }, 201) : json([])))
    vi.stubGlobal('fetch', fetchMock)
    render(<AuditSinks language="en" setError={vi.fn()} />)
    await waitFor(() => expect(screen.getByLabelText('Name')).toBeTruthy())
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Splunk' } })
    fireEvent.change(screen.getByLabelText('HTTPS address of the collector'), { target: { value: 'https://siem.example.com/x' } })
    fireEvent.click(screen.getByLabelText(/Also send the existing log/))
    fireEvent.click(screen.getByRole('button', { name: 'Add destination' }))
    await waitFor(() => expect(fetchMock.mock.calls.some(call => call[1]?.method === 'POST')).toBe(true))
    const post = fetchMock.mock.calls.find(call => call[1]?.method === 'POST')!
    expect(JSON.parse(post[1].body)).toEqual({ name: 'Splunk', url: 'https://siem.example.com/x', from_beginning: true })
  })

  it('will not submit a signing secret that is too short', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(json([])))
    render(<AuditSinks language="en" setError={vi.fn()} />)
    await waitFor(() => expect(screen.getByLabelText('Name')).toBeTruthy())
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'X' } })
    fireEvent.change(screen.getByLabelText('HTTPS address of the collector'), { target: { value: 'https://siem.example.com/x' } })
    fireEvent.change(screen.getByLabelText(/Signing secret/), { target: { value: 'short' } })
    expect((screen.getByRole('button', { name: 'Add destination' }) as HTMLButtonElement).disabled).toBe(true)
  })
})

it.each([
  ['en', 'Enabled', 'Sending'],
  ['tr', 'Etkin', 'G\u00f6nderiyor'],
] as const)('shows enabled audit sinks without claiming active delivery (%s)', async (language, label, oldLabel) => {
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    if (url !== '/api/v1/audit-sinks' || (init?.method ?? 'GET') !== 'GET' || init?.body != null) throw new Error('Unexpected fixture request')
    return json([
      {id:'new', name:'Synthetic new', enabled:true, last_seq:0, behind:0, last_success_at:null, last_error:null, failures:0},
      {id:'past', name:'Synthetic past', enabled:true, last_seq:1, behind:0, last_success_at:'2026-11-15T10:00:00Z', last_error:null, failures:0},
    ])
  })
  vi.stubGlobal('fetch', fetchMock)
  render(<AuditSinks language={language} setError={vi.fn()} />)
  const labels = await screen.findAllByText(label, {exact:true})
  expect(labels).toHaveLength(2)
  for (const status of labels) expect(status.classList.contains('completed')).toBe(false)
  expect(screen.queryByText(oldLabel, {exact:true})).toBeNull()
  const fresh = screen.getByText('Synthetic new').closest('tr')!
  const old = screen.getByText('Synthetic past').closest('tr')!
  expect(fresh.querySelectorAll('td')[2].textContent).toBe('\u2014')
  expect(old.querySelectorAll('td')[2].textContent).not.toBe('\u2014')
  expect(fetchMock.mock.calls.map(([url,init])=>[url,init?.method??'GET',init?.body])).toEqual([['/api/v1/audit-sinks','GET',undefined]])
})
