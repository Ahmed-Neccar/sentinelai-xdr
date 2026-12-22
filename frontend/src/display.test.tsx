import {afterEach,expect,it,vi} from 'vitest'
import {act,cleanup,fireEvent,render,renderHook,screen,within} from '@testing-library/react'
import App from './App'
import {useDisplay} from './display'

afterEach(()=>{cleanup();localStorage.clear();vi.unstubAllGlobals();window.history.replaceState(null,'','/')})
it('isolates language, view and theme across identities and restores them',()=>{
  const first={organization_id:'a',id:'1'}
  const {result,rerender}=renderHook(user=>useDisplay(user),{initialProps:first})
  const saved={basic:false,language:'tr',theme:'contrast'} as const
  act(()=>result.current.change(saved))
  for(const user of [{...first,id:'2'},{...first,organization_id:'b'}]){
    rerender(user)
    expect(result.current).toMatchObject({basic:true,language:'en',theme:'dark'})
  }
  rerender(first)
  expect(result.current).toMatchObject(saved)
})
function open(role:string,slug:string){
  window.history.replaceState(null,'','#/'+slug)
  vi.stubGlobal('fetch',vi.fn(async url=>{
    if(String(url).endsWith('/auth/refresh'))return Response.json({access_token:'test',user:{id:'1',organization_id:'a',email:'test@example.invalid',roles:[role]}})
    if(String(url).endsWith('/dashboard/summary'))return Response.json({open_cases:3,detection_count:7})
    return Response.json({},{status:503})
  }))
  render(<App/>)
}
it.each(['users','network-discovery'])('guards direct auditor route %s and expanded menu',async slug=>{
  open('auditor',slug)
  await screen.findByRole('main',{name:'Overview'})
  expect(await screen.findByText('Open cases · 3 / Findings · 7')).toBeTruthy()
  expect(screen.queryByText('Analyst workflow')).toBeNull()
  const menu=within(screen.getByRole('navigation',{name:'Main menu'}))
  expect(menu.queryByText('Rules')).toBeNull()
  fireEvent.change(screen.getByLabelText('View'),{target:{value:'pro'}})
  expect(menu.getByText('Rules')).toBeTruthy()
  expect(menu.queryByText('Users')).toBeNull()
  expect(menu.queryByText('Network discovery')).toBeNull()
})
it('switches to Turkish and navigates the analyst workflow',async()=>{
  open('analyst','overview')
  await screen.findByText('Analyst workflow')
  fireEvent.change(screen.getByLabelText('Interface language'),{target:{value:'tr'}})
  expect(screen.getByText('Yönetici özeti')).toBeTruthy()
  fireEvent.click(screen.getByText('2. Olayları incele'))
  expect(window.location.hash).toBe('#/events')
})
it('keeps display controls keyboard accessible at narrow widths with reduced motion',async()=>{
  vi.stubGlobal('innerWidth',320)
  open('administrator','overview')
  const control=await screen.findByLabelText('View')
  control.focus()
  expect(document.activeElement).toBe(control)
  fireEvent.change(control,{target:{value:'pro'}})
  expect(within(screen.getByRole('navigation',{name:'Main menu'})).getByText('Users')).toBeTruthy()
  const fsModule='node:fs'
  const {readFileSync,existsSync}=await import(/* @vite-ignore */ fsModule)
  const file='src/design/workspace.css'
  const css=readFileSync(existsSync(file)?file:'frontend/'+file,'utf8')
  expect(css).toMatch(/max-width:\s*540px/)
  expect(css).toMatch(/prefers-reduced-motion:reduce[^@]*animation:none/)
  expect(css).toContain(':focus-visible')
})
