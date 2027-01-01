// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import MlStatus from './MlStatus'

afterEach(cleanup)
const rates = {fp:1, precision:40/41, recall:.5, f1:80/121, fpr:1/920}
const full = {...rates, tp:40, fn:40, tn:919}
const report = (methods:object) => ({
  status:'disabled', benchmark:{source:'synthetic', production_approved:false,
    periods:{test:{entities:1000}}, methods}
})

for (const language of ['en','tr'] as const) {
  const missed = language === 'tr' ? 'Kaçırılan pozitifler' : 'False negatives'
  it(language + ' compares misses with positive examples and retains only a labelled stale result',async()=>{
    const apiRequest=vi.fn().mockResolvedValueOnce(report({tree:full}))
      .mockResolvedValueOnce(report({tree:{...full, fn:0}}))
      .mockResolvedValueOnce(report({tree:rates}))
    render(<MlStatus language={language} apiRequest={apiRequest}/>)
    const line=await screen.findByText(new RegExp(missed))
    expect(line.textContent).toContain('40 / 80')
    expect(line.textContent).toContain(language==='tr'?'FNR %50':'FNR 50%')
    fireEvent.click(screen.getByRole('button'))
    await screen.findByRole('alert')
    expect(screen.getByText(/güncel değil|not current/i)).toBeTruthy()
    expect(screen.getByText(new RegExp(missed)).textContent).toContain('40 / 80')
    fireEvent.click(screen.getByRole('button'))
    await screen.findByRole('button',{name:language==='tr'?'Yenile':'Refresh'})
    await screen.findByText(/Precision/)
    expect(screen.queryByText(new RegExp(missed))).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })
  it.each([
    {fn:null}, {tp:undefined}, {tn:-1}, {precision:0}, {recall:0}, {fpr:1}, {f1:1},
    {tp:39, fn:41, precision:39/40, recall:39/80, f1:78/120, tn:918},
    {tp:41, fn:40, tn:918, precision:41/42, recall:41/81, fpr:1/919, f1:82/123},
  ])(language + ' rejects inconsistent counts or denominators %#',async patch=>{
    render(<MlStatus language={language} apiRequest={async()=>report({tree:full, rules:{...full,...patch}})}/>)
    await screen.findByRole('alert')
    expect(screen.queryByText(/Precision/)).toBeNull()
  })
}
