import { act, cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import BentoOverview from './BentoOverview'
import { translate } from '../../i18n'

vi.mock('../../SystemHealth', () => ({ default: () => null }))
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers() })

const confirmed = {event_count:1234, detection_count:23, open_cases:4}
function fixture(reply: () => Response | Promise<Response>) {
  vi.useFakeTimers()
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if (url.endsWith('/dashboard/summary')) return reply()
    if (url.endsWith('/ready')) return Response.json({status:'ready',database:true,redis:true})
    return Response.json(url.includes('/sessions') ? [] : {items:[]})
  }))
}
const tick = (ms=0) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })
const labels = ['Events ingested','Findings to review','Open cases']
const copy = {
  en: {missing:'Count unavailable', stale:'Last confirmed count (not current)', refreshing:'Refreshing summary…', failed:'Current summary unavailable.', fmt:'1,234'},
  tr: {missing:'Sayı alınamadı', stale:'Son doğrulanan sayı (güncel değil)', refreshing:'Özet yenileniyor…', failed:'Güncel özet alınamadı.', fmt:'1.234'},
}
function card(label:string, language:'en'|'tr') {
  const element = screen.getByText(translate(label,language), {selector:'.bento-metric small'}).closest('.bento-metric')!
  return {value:(element.querySelector('.count-up [aria-hidden]')??element.querySelector('strong'))!.textContent, text:element.textContent, animation:element.querySelector('.count-up')}
}
for (const language of ['en','tr'] as const) {
  const words=copy[language]
  const mount = () => render(<BentoOverview language={language} setSection={vi.fn()} setError={vi.fn()}/>)
  const desc = (text:string) => screen.getByRole('button',{name:translate('Findings to review',language)+': '+translate('open',language),description:text})
  it(language+' distinguishes initial loading and failed GET from confirmed zero, including accessible metric description', async()=>{
    let resolve!:(response:Response)=>void
    const pending = new Promise<Response>(r=>resolve=r)
    let first=true
    fixture(()=>first?(first=false,pending):Response.json({event_count:0,detection_count:0,open_cases:0}))
    mount()
    expect(screen.getByRole('status').textContent).toBe(translate('Loading workspace data…',language))
    expect(document.querySelector('.bento-metrics')).toBeNull()
    await act(async()=>resolve(Response.json({}, {status:503})))
    for(const label of labels){
      expect(card(label,language).value).toBe('—')
      expect(card(label,language).text).toContain(words.missing)
      expect(card(label,language).animation).toBeNull()
    }
    const button=desc(words.missing)
    await tick(15000)
    for(const label of labels) expect(card(label,language).value).toBe('0')
    expect(desc('0')).toBe(button)
    expect(screen.queryByText(words.missing)).toBeNull()
  })
  it(language+' preserves confirmed numbers with adjacent non-current text during pending refresh and failure; recovers in place', async()=>{
    let resolve!:(response:Response)=>void
    let attempt=0
    const pending=new Promise<Response>(r=>resolve=r)
    fixture(()=>++attempt===1?Response.json(confirmed):attempt===2?pending:Response.json({event_count:8,detection_count:9,open_cases:1}))
    mount(); await tick(1000)
    const button=desc('23')
    button.focus()
    await tick(15000)
    expect(screen.getByText(words.refreshing,{exact:false})).toBeTruthy()
    for(const label of labels) expect(card(label,language).text).toContain(words.stale)
    expect(desc('23 · '+words.stale)).toBe(button)
    await act(async()=>resolve(Response.json({}, {status:503})))
    expect(screen.getByText(words.failed,{exact:false})).toBeTruthy()
    expect(card(labels[0],language).value).toBe(words.fmt)
    expect(desc('23 · '+words.stale)).toBe(button)
    await tick(15000)
    expect(desc('9')).toBe(button)
    expect(document.activeElement).toBe(button)
    expect(card(labels[0],language).value).toBe('8')
    expect(screen.queryByText(words.stale)).toBeNull()
  })
  it(language+' does not coerce missing, null, or incorrectly typed count fields into zero', async()=>{
    fixture(()=>Response.json({event_count:null,detection_count:'0'}))
    mount();await tick()
    for (const label of labels) {
      expect(card(label,language).value).toBe('—')
      expect(card(label,language).text).toContain(words.missing)
    }
    expect(desc(words.missing)).toBeTruthy()
  })
}
