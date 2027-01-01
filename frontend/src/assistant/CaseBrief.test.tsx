// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import CaseBrief from './CaseBrief'
import { caseReview, type Finding } from './caseReview'

afterEach(()=> {cleanup();vi.unstubAllGlobals()})
const shared = {id:'e2',host_id:'a',event_type:'login'}
const findings = [
  {id:'a',title:'Open',severity:'low',events:[{id:'e1'}, shared]},
  {id:'b',title:'Open',severity:'high',events:[{...shared}]},
  {id:'c',title:'Another',severity:'unknown',events:[]},
]

for (const language of ['tr','en'] as const) {
  const tr=language==='tr'
  it(language+' links identical titles to the exact finding and both copies of a shared event locally',()=>{
    const network=vi.fn()
    vi.stubGlobal('fetch',network)
    render(<div role="dialog">
      <article id="case-finding-a" tabIndex={-1}/>
      <article id="case-finding-b" tabIndex={-1}/>
      <div id="case-event-a-e2" tabIndex={-1}/>
      <div id="case-event-b-e2" tabIndex={-1}/>
      <CaseBrief findings={findings} language={language} stale={false}/>
    </div>)
    expect(screen.getByText(/1 \/ 2/)).toBeTruthy()
    expect(screen.getByText(tr?/sıralamaya alınmayan/:/excluded from ranking/)).toBeTruthy()
    const jump=screen.getByRole('button',{name:tr?/Bulguya git 2/:/Go to finding 2/})
    fireEvent.click(jump)
    expect(document.activeElement?.id).toBe('case-finding-b')
    for(const [index,source] of [[1,'a'],[2,'b']] as const){
      fireEvent.click(screen.getByRole('button',{name:(tr?'Ortak olay · Bulgu ':'Shared event · Finding ')+index}))
      expect(document.activeElement?.id).toBe('case-event-'+source+'-e2')
    }
    expect(network).not.toHaveBeenCalled()
  })
  it(language+' withdraws stale guidance and distinguishes incomplete, conflicting and empty evidence',()=>{
    const brief=(rows:Finding[]|null,stale=false)=><CaseBrief findings={rows} language={language} stale={stale}/>
    const {rerender}=render(brief(findings))
    rerender(brief(findings,true))
    expect(screen.queryByRole('button')).toBeNull()
    expect(screen.getByText(tr?/güncel vaka/:/current case/)).toBeTruthy()
    rerender(brief([{...findings[0],events:null}]))
    expect(screen.getByText(tr?/kanıtlar eksik/:/incomplete/)).toBeTruthy()
    rerender(brief([findings[0],{...findings[1],events:[{...shared,host_id:'b'}]}]))
    expect(screen.getByRole('alert').textContent).toMatch(tr?/tutarsız/:/conflict/)
    expect(screen.queryByRole('button')).toBeNull()
    rerender(brief([]))
    expect(screen.getByText(tr?/bağlı bulgu yok/:/No linked findings/)).toBeTruthy()
    rerender(brief([findings[0]]))
    expect(screen.getAllByRole('button')).toHaveLength(1)
  })
}

it('compares each shared event only once and does not count titles as links',()=>{
  const reviewed=caseReview([...findings,{...findings[0],id:'d',severity:'high'}])
  expect(reviewed).toMatchObject({state:'ready',total:2,shared:2,first:{index:3},unknown:1})
  expect(caseReview([{...findings[0], events:[{id:'e3'}]},findings[1]])).toMatchObject({shared:0,pair:null})
  expect(caseReview([findings[0],findings[0]]).state).toBe('incomplete')
})
