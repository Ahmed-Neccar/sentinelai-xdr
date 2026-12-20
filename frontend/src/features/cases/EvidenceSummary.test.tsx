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
