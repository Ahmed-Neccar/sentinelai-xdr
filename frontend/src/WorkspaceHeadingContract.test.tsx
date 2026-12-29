import {act, cleanup, render, screen} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import App from './App'
import Assistant from './assistant/Assistant'
import {setAccessToken, setHttpLanguage} from './services/http'

const user={id:'00000000-0000-4000-8000-000000000081',organization_id:'00000000-0000-4000-8000-000000000082',email:'heading@example.invalid',full_name:'Heading fixture',roles:['analyst'],is_active:true}
afterEach(()=>{
  cleanup();vi.unstubAllGlobals();vi.restoreAllMocks()
  localStorage.clear();history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')
})
const routes=[
  {language:'en',route:'ml-status',label:'Model status'},
  {language:'tr',route:'ml-status',label:'Model durumu'},
  {language:'en',route:'ai-assistant',label:'Investigation assistant'},
  {language:'tr',route:'ai-assistant',label:'İnceleme asistanı'}
]
it.each(routes)('renders one native named H1 for $route ($language)',async({language,route,label})=>{
  localStorage.setItem('sentinel-language',language)
  history.replaceState(null,'','#/'+route)
  vi.stubGlobal('fetch',vi.fn(async(url:string)=>{
    if(url==='/api/v1/auth/refresh')return Response.json({access_token:'heading-fixture',user})
    if(url==='/api/v1/ml/status')return Response.json({status:'unavailable',version:null,benchmark:null,production_approved:false})
    if(url.startsWith('/api/v1/detections?'))return Response.json({items:[],total:0})
    if(url==='/api/v1/cases/pending-approvals')return Response.json({items:[],waiting_for_me:0})
    return Response.json({},{status:503})
  }))
  const view=render(<App/>)
  await act(async()=>{})
  expect(screen.getByRole('heading',{level:1,name:label})).toBeTruthy()
  expect(view.container.querySelectorAll('h1')).toHaveLength(1)
})
it('embedded case assistant keeps a subordinate heading by default',()=>{
  const view=render(<Assistant language="en" apiRequest={vi.fn()}/>)
  expect(screen.getByRole('heading',{level:2,name:'Investigation assistant'})).toBeTruthy()
  expect(view.container.querySelector('h1')).toBeNull()
})
