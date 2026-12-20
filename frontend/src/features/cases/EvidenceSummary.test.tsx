import { afterEach, expect, it } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { EvidenceSummary } from './EvidenceSummary'

afterEach(cleanup)

it('counts shared events once and navigates to the source in the same case',()=>{
  const findings=['a','b'].map(id=>({id,title:id,events:[{id:'same'}]}))
  render(<div role="dialog"><EvidenceSummary findings={findings} language="en"/>
    <article id="case-finding-b" tabIndex={-1}>Source B</article></div>)
  expect(screen.getByText(/Unique events · 1/)).toBeTruthy()
  fireEvent.click(screen.getByText('b · b'))
  expect(document.activeElement).toBe(screen.getByText('Source B'))
})

it('reports missing evidence without constructing a source',()=>{
  render(<EvidenceSummary language="tr"/>)
  expect(screen.getByRole('status').textContent).toContain('yeterli kanıt yok')
  expect(screen.queryByRole('button')).toBeNull()
})

const first={id:'event1',event_type:'auth.success',event_time:'2026-02-01T10:00:00+03:00',host_id:'Desk'}
const second={id:'event2',event_type:'process.start',event_time:'2026-02-01T08:00:00Z',host_id:'Lab'}
const data=[{id:'a',title:'A',events:[second,first]},{id:'b',title:'B',events:[first]}]

it('links a shared event to both original rows and orders by absolute time',()=>{
  render(<div role="dialog"><EvidenceSummary language="en" findings={data}/>
    <div tabIndex={-1} id="case-event-b-event1">Source row</div></div>)
  const rows=screen.getAllByRole('listitem').filter(x=>x.querySelector('time'))
  expect(rows).toHaveLength(2)
  expect(rows[0].textContent).toContain('auth.success')
  expect(rows[0].querySelectorAll('button')).toHaveLength(2)
  fireEvent.click(screen.getByRole('button',{name:'Source 2 · event1'}))
  expect(document.activeElement).toBe(screen.getByText('Source row'))
})

it.each(['en','tr'] as const)('applies observed pairs only, handles no matches and resets in %s',language=>{
  render(<EvidenceSummary language={language} findings={data}/>)
  fireEvent.click(screen.getByRole('button',{name:/Desk.*auth.success/}))
  expect(document.querySelectorAll('time')).toHaveLength(1)
  fireEvent.change(screen.getAllByRole('combobox')[0],{target:{value:'Lab'}})
  expect(screen.getByRole('status').textContent).toMatch(/No events match|eşleşen olay yok/)
  fireEvent.click(screen.getByRole('button',{name:/Clear|Temizle/}))
  expect(document.querySelectorAll('time')).toHaveLength(2)
})

it('keeps untrusted text inert and does not focus a source outside this case',()=>{
  const weird={...first,event_time:'invalid',host_id:'<a href="https://example.test">open</a>'}
  render(<><div role="dialog"><EvidenceSummary language="en" findings={[{id:'a',title:'A',events:[weird]},{id:'b',title:'B'}]}/></div>
    <div tabIndex={-1} id="case-event-a-event1">Other case</div></>)
  expect(screen.queryByRole('link')).toBeNull()
  expect(screen.getByText('Unknown time')).toBeTruthy()
  expect(screen.getByText(/Findings without linked events/)).toBeTruthy()
  fireEvent.click(screen.getByRole('button',{name:'Source 1 · event1'}))
  expect(document.activeElement).not.toBe(screen.getByText('Other case'))
})
