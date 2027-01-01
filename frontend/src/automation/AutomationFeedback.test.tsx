import {act, cleanup, fireEvent, render, screen, within} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import AutomationCenter from './AutomationCenter'
import { audit, center, version as fixtureVersion, step, failed, skipped } from './automationTestFixtures'

afterEach(cleanup)

const empty = center()
const version = fixtureVersion()
const saved = {...empty, versions:[version]}
const deferred = () => {
  let resolve!: (value: unknown) => void
  let reject!: (reason: Error) => void
  const promise = new Promise<unknown>((yes,no)=>{resolve=yes; reject=no})
  return {promise,resolve,reject}
}
const postCount = (request: ReturnType<typeof vi.fn>) =>
  request.mock.calls.filter(call=>call[1]?.method==='POST').length
const texts = {
  en:{propose:'Propose version',refresh:'Refresh',current:'Up to date',loading:'Loading…',
    empty:'No versions yet.',saving:'Saving…',savedRefreshing:'Saved. Refreshing version history…',
    stale:'Saved. Version history is out of date. Refresh the history; do not repeat the operation.',
    saved:'Saved',failed:'Save not confirmed. Refresh the history before trying again.',
    loadFailed:'Version history could not be loaded. Refresh to try again.'},
  tr:{propose:'Sürüm öner',refresh:'Yenile',current:'Güncel',loading:'Yükleniyor…',
    empty:'Henüz sürüm yok.',saving:'Kaydediliyor…',savedRefreshing:'Kaydedildi. Sürüm geçmişi yenileniyor…',
    stale:'Kaydedildi. Sürüm geçmişi güncel değil. Geçmişi yenileyin; işlemi tekrarlamayın.',
    saved:'Kaydedildi',failed:'Kayıt doğrulanamadı. Tekrar denemeden önce geçmişi yenileyin.',
    loadFailed:'Sürüm geçmişi yüklenemedi. Yenileyerek tekrar deneyin.'}
} as const

it.each(['en','tr'] as const)('keeps an acknowledged POST separate from failed GET and retries GET only (%s)', async language=>{
  const t = texts[language]
  const post = deferred(), refresh = deferred(), retry = deferred()
  const request = vi.fn().mockResolvedValueOnce(empty)
    .mockReturnValueOnce(post.promise).mockReturnValueOnce(refresh.promise).mockReturnValueOnce(retry.promise)
  render(<AutomationCenter language={language} apiRequest={request}/>)
  await screen.findByText(t.current)
  const button = screen.getByRole('button',{name:t.propose}) as HTMLButtonElement
  const form = button.closest('form')!
  const refreshButton = screen.getByRole('button',{name:t.refresh}) as HTMLButtonElement

  fireEvent.submit(form)
  expect(postCount(request)).toBe(1)
  expect(button.matches(':disabled')).toBe(true)
  await act(async()=>{post.resolve({version:1});await post.promise})
  expect(request).toHaveBeenLastCalledWith('/automation')
  expect(button.matches(':disabled')).toBe(true)

  await act(async()=>{refresh.reject(new Error('GET 503'));await refresh.promise.catch(()=>{})})
  const status = screen.getByRole('status')
  expect(status.textContent).toContain(t.stale)
  expect(status.getAttribute('aria-live')).toBe('polite')
  expect(status.getAttribute('aria-atomic')).toBe('true')
  expect(button.matches(':disabled')).toBe(true)
  expect(refreshButton.disabled).toBe(false)
  expect(screen.queryByText(t.empty)).toBeNull()

  fireEvent.submit(form)
  expect(postCount(request)).toBe(1)
  fireEvent.click(refreshButton)
  expect(request).toHaveBeenLastCalledWith('/automation')
  expect(screen.getByRole('status').textContent).toContain(t.savedRefreshing)
  expect(button.matches(':disabled')).toBe(true)
  await act(async()=>{retry.resolve(saved);await retry.promise})
  await screen.findByRole('heading',{name:/triage v1/})
  expect(screen.getByRole('status').textContent).toContain(t.saved)
  expect(button.matches(':disabled')).toBe(false)
  expect(postCount(request)).toBe(1)
  expect(request.mock.calls.map(call=>call[1]?.method??'GET')).toEqual(['GET','POST','GET','GET'])
})

it.each(['en','tr'] as const)('does not claim success when POST rejects (%s)', async language=>{
  const t=texts[language]
  const request = vi.fn().mockResolvedValueOnce(empty)
    .mockRejectedValueOnce(new Error('POST 409')).mockResolvedValueOnce(empty)
  render(<AutomationCenter language={language} apiRequest={request}/>)
  fireEvent.click(await screen.findByRole('button',{name:t.propose}))
  await screen.findByText('POST 409')
  const status=screen.getByRole('status')
  expect(status.textContent).toContain(t.failed)
  expect(status.textContent).not.toContain(t.saved)
  expect(request.mock.calls.map(call=>call[1]?.method??'GET')).toEqual(['GET','POST'])
  expect((screen.getByRole('button',{name:t.propose}) as HTMLButtonElement).matches(':disabled')).toBe(true)
  fireEvent.click(screen.getByRole('button',{name:t.refresh}))
  await screen.findByText(t.current)
  expect(postCount(request)).toBe(1)
  expect(within(screen.getByRole('status')).queryByText(t.saved)).toBeNull()
})

it.each(['en','tr'] as const)('distinguishes initial loading, failed load, and a genuinely empty history (%s)', async language=>{
  const t=texts[language]
  const first=deferred(), retry=deferred()
  const request=vi.fn().mockReturnValueOnce(first.promise).mockReturnValueOnce(retry.promise)
  render(<AutomationCenter language={language} apiRequest={request}/>)
  expect(screen.getByRole('status').textContent).toContain(t.loading)
  expect(screen.queryByText(t.empty)).toBeNull()
  expect(screen.queryByRole('button',{name:t.propose})).toBeNull()
  await act(async()=>{first.reject(new Error('GET 503'));await first.promise.catch(()=>{})})
  expect(screen.getByRole('status').textContent).toContain(t.loadFailed)
  expect(screen.queryByText(t.empty)).toBeNull()
  fireEvent.click(screen.getByRole('button',{name:t.refresh}))
  expect(screen.getByRole('status').textContent).toContain(t.loading)
  await act(async()=>{retry.resolve(empty);await retry.promise})
  expect(await screen.findByText(t.empty)).toBeTruthy()
  expect(screen.getByRole('status').textContent).toContain(t.current)
  expect(postCount(request)).toBe(0)
})

it('locks two synchronous submissions and announces acknowledgement while the GET is pending', async()=>{
  const post=deferred(), read=deferred()
  const request=vi.fn().mockResolvedValueOnce(empty).mockReturnValueOnce(post.promise)
    .mockReturnValue(read.promise)
  const {rerender}=render(<AutomationCenter language="en" apiRequest={request}/>)
  const form=(await screen.findByRole('button',{name:'Propose version'})).closest('form')!
  // Programmatic/keyboard submission can bypass native button disabled state.
  act(()=>{fireEvent.submit(form);fireEvent.submit(form)})
  expect(postCount(request)).toBe(1)
  expect(screen.getByRole('status').textContent).toContain(texts.en.saving)
  await act(async()=>{post.resolve({version:1});await post.promise})
  expect(screen.getByRole('status').textContent).toContain(texts.en.savedRefreshing)
  rerender(<AutomationCenter language="tr" apiRequest={request}/>)
  expect(screen.getByRole('status').textContent).toContain(texts.tr.savedRefreshing)
  await act(async()=>{read.resolve(saved);await read.promise})
  expect(screen.getByRole('status').textContent).toContain(texts.tr.saved)
  expect(postCount(request)).toBe(1)
})

it('locks stale history actions until a read succeeds, even after another failed retry', async()=>{
  const otherRuns={'demo-2':skipped(['trigger','scope','minimum']),'demo-3':skipped()}
  const previous={...saved, versions:[fixtureVersion({requires_approval:false,steps:[step('local_case')],runs:otherRuns,
    audit:[audit(),audit('skipped',{sample:'demo-2',attempts:[]}),audit('skipped',{sample:'demo-3',attempts:[]})]})]}
  const run=failed('local_case')
  const next={...previous,versions:[{...previous.versions[0],
    audit:[...previous.versions[0].audit,audit('failed',{sample:'demo-1',attempts:[run.failure]})],runs:{...otherRuns,'demo-1':run}}]}
  const request=vi.fn().mockResolvedValueOnce(previous).mockResolvedValueOnce(run)
    .mockRejectedValueOnce(new Error('GET 503')).mockRejectedValueOnce(new Error('GET 503'))
    .mockResolvedValueOnce(next)
  render(<AutomationCenter language="en" apiRequest={request}/>)
  const simulate=await screen.findByRole('button',{name:'Simulate'}) as HTMLButtonElement
  fireEvent.click(simulate)
  await screen.findByText(texts.en.stale)
  expect(simulate.disabled).toBe(true)
  expect((screen.getByRole('button',{name:'Cancel'}) as HTMLButtonElement).disabled).toBe(true)
  expect(screen.getByRole('heading',{name:/triage v1/})).toBeTruthy()
  fireEvent.click(simulate)
  fireEvent.click(screen.getByRole('button',{name:'Refresh'}))
  await screen.findByText(texts.en.stale)
  expect(simulate.disabled).toBe(true)
  fireEvent.click(screen.getByRole('button',{name:'Refresh'}))
  await screen.findByText('Failed · 0 s')
  expect(screen.queryByRole('button',{name:'Simulate'})).toBeNull()
  expect(screen.getByRole('status').textContent).toContain(texts.en.saved)
  expect(postCount(request)).toBe(1)
  expect(request.mock.calls.map(call=>call[1]?.method??'GET')).toEqual(['GET','POST','GET','GET','GET'])
})
