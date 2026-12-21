import { afterEach, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { api } from '../../services/http'
import { AnalystFeedback } from './AnalystFeedback'

vi.mock('../../services/http',()=>({api:vi.fn()}))
afterEach(()=>{cleanup();vi.resetAllMocks()})
const detail={id:'finding1',title:'Example',severity:'low',status:'open',created_at:'2026-01-01',evidence_events:[],
  related_cases:[{id:'a',title:'One'},{id:'b',title:'Two'}]}

it('requires a linked case and write access',()=>{
  const view=render(<AnalystFeedback language="en" detail={detail} canWrite={false}/>)
  expect(screen.queryByRole('button')).toBeNull()
  view.rerender(<AnalystFeedback language="en" detail={{...detail,related_cases:[]}} canWrite/>)
  expect(screen.getByRole('status').textContent).toContain('linked case')
  expect(api).not.toHaveBeenCalled()
})

it.each(['en','tr'] as const)('writes only to the explicitly selected case in %s',async language=>{
  vi.mocked(api).mockResolvedValue({})
  render(<AnalystFeedback language={language} detail={detail} canWrite/>)
  const [target,decision]=screen.getAllByRole('combobox')
  fireEvent.change(decision,{target:{value:'false_positive'}})
  fireEvent.click(screen.getByRole('button'))
  expect(api).not.toHaveBeenCalled()
  fireEvent.change(target,{target:{value:'b'}})
  fireEvent.change(screen.getByRole('textbox'),{target:{value:'Sample'}})
  fireEvent.click(screen.getByRole('button'))
  expect((await screen.findByRole('status')).textContent).toContain('Two')
  expect(api).toHaveBeenCalledExactlyOnceWith('/cases/b/comments',{method:'POST',body:JSON.stringify({body:'[Finding finding1] false_positive\nSample'})})
})

it('preserves a draft after an unconfirmed response',async()=>{
  vi.mocked(api).mockRejectedValue(new Error('private'))
  render(<AnalystFeedback language="tr" detail={{...detail,related_cases:detail.related_cases.slice(0,1)}} canWrite/>)
  fireEvent.change(screen.getAllByRole('combobox')[1],{target:{value:'relevant'}})
  fireEvent.change(screen.getByRole('textbox'),{target:{value:'draft'}})
  fireEvent.click(screen.getByRole('button'))
  expect((await screen.findByRole('alert')).textContent).not.toContain('private')
  expect(screen.getByDisplayValue('draft')).toBeTruthy()
})
