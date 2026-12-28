import {afterEach, expect, it, vi} from 'vitest'
import {act, cleanup, fireEvent, render, screen} from '@testing-library/react'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  localStorage.clear()
  history.replaceState(null, '', '#/')
  setAccessToken('')
  setHttpLanguage('en')
})

function mount(section: string, language: string, feed: Promise<Response>) {
  const user = {
    id: '00000000-0000-4000-8000-000000000001',
    organization_id: '00000000-0000-4000-8000-000000000002',
    email: 'fixture@example.invalid', full_name: 'Fixture', roles: ['administrator'], is_active: true,
  }
  localStorage.setItem('sentinel-language', language)
  history.replaceState(null, '', '#/' + section)
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url === '/api/v1/auth/refresh') return Response.json({access_token: 'test', user})
    if (url === '/api/v1/detections?page_size=30') return feed
    if (url === '/api/v1/cases/pending-approvals') return Response.json({items: [], waiting_for_me: 0})
    if (url === '/api/v1/ml/status') return Response.json({status: 'disabled', benchmark: null, production_approved: false})
    return Response.json({}, {status: 503})
  }))
  render(<App/>)
}

it.each(['tr', 'en'])('keeps the open alarm menu and focus through the first response (%s)', async language => {
  let deliver!: (response: Response) => void
  mount('ml-status', language, new Promise(resolve => { deliver = resolve }))
  const label = language === 'tr' ? 'Alarm merkezi' : 'Alarm center'
  const trigger = await screen.findByRole('button', {name: label + ' · 0'})
  trigger.focus()
  fireEvent.click(trigger)
  expect(trigger.getAttribute('aria-expanded')).toBe('true')
  const finding = {
    id: '00000000-0000-4000-8000-000000000003', severity: 'high',
    title: 'Synthetic finding', created_at: '2026-01-01T00:00:00Z',
  }
  await act(async () => deliver(Response.json({items: [finding], total: 1, page: 1, page_size: 30})))
  expect(screen.getByRole('button', {name: label + ' · 0'})).toBe(trigger)
  expect(document.activeElement).toBe(trigger)
  expect(screen.getByRole('region', {name: label}).textContent).toContain(finding.title)
})

it('keeps administrator settings and header sibling keys distinct', async () => {
  const errors = vi.spyOn(console, 'error')
  mount('settings', 'en', Promise.resolve(Response.json({items: [], total: 0, page: 1, page_size: 30})))
  await screen.findByRole('heading', {name: 'Organization license'})
  expect(errors.mock.calls.filter(args => String(args[0]).includes('same key'))).toEqual([])
})
