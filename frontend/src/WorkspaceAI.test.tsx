import {afterEach, expect, it, vi} from 'vitest'
import {cleanup, fireEvent, render, screen} from '@testing-library/react'
import App, {CaseDetail} from './App'

afterEach(()=>{
  cleanup()
  vi.unstubAllGlobals()
  localStorage.clear()
  history.replaceState(null,'','#/')
})

it('separates simulations and refreshes sensor progress without writing', async()=>{
  const request=vi.fn(async()=>Response.json({id:'c',title:'Synthetic case',severity:'low',priority:'p1',status:'new',response_simulations:[
    {id:'1',action_type:'simulate_host_isolation',status:'simulated'},
    {id:'2',action_type:'block_source_ip',status:'approved',enforcement_status:request.mock.calls.length===1?'pending':'applied'}
  ]}))
  vi.stubGlobal('fetch',request)
  render(<CaseDetail caseRow={{id:'c'}} canMutate isAdmin={false} actorId="a" assignees={[]} close={()=>{}} setError={()=>{}}/>)
  await screen.findByText('Simulation · simulate host isolation')
  screen.getByText('Real action · block source ip')
  screen.getByText('waiting for the sensor')
  fireEvent.click(screen.getByText('Refresh response progress'))
  await screen.findByText('in effect')
  fireEvent.click(screen.getByText('Open AI analysis'))
  screen.getByRole('heading',{name:'Investigation assistant'})
  expect(request).toHaveBeenCalledTimes(2)
})

it.each(['ai-assistant','automation','ml-status'])('guards direct links to %s',async slug=>{
  localStorage.setItem('sentinel-language','en')
  history.replaceState(null,'','#/'+slug)
  vi.stubGlobal('fetch',vi.fn(async url=>String(url).endsWith('/auth/refresh')
    ?Response.json({access_token:'test',user:{id:'demo',email:'demo@example.invalid',roles:['viewer']}})
    :Response.json({},{status:503})))
  render(<App/>)
  await screen.findByRole('main',{name:'Overview'})
  expect(screen.getByRole('navigation').textContent).not.toMatch(/AI assistant|ML status|Automation/)
})
