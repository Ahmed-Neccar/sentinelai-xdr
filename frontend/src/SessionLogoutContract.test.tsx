import {act,cleanup,fireEvent,render,screen} from '@testing-library/react'
import {afterEach,expect,it,vi} from 'vitest'
import App from './App'
import {getAccessToken,setAccessToken,setHttpLanguage} from './services/http'

const actor={id:'00000000-0000-4000-8000-000000000091',organization_id:'00000000-0000-4000-8000-000000000092',email:'logout@example.invalid',full_name:'Logout fixture',roles:['analyst'],is_active:true}
function deferred(){let resolve!:(r:Response)=>void;const promise=new Promise<Response>(r=>resolve=r);return {promise,resolve}}
afterEach(()=>{cleanup();vi.unstubAllGlobals();localStorage.clear();sessionStorage.clear();history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')})
async function mount(language:'en'|'tr',logout:Promise<Response>){
 localStorage.setItem('sentinel-language',language)
 history.replaceState(null,'','#/events')
 const fetcher=vi.fn(async(url:string)=>{
  if(url==='/api/v1/auth/refresh')return Response.json({access_token:'synthetic-session',user:actor})
  if(url==='/api/v1/auth/logout')return logout
  if(url.startsWith('/api/v1/events?'))return Response.json({items:[],total:0,page:1,page_size:100})
  if(url.startsWith('/api/v1/detections?'))return Response.json({items:[],total:0})
  if(url==='/api/v1/cases/pending-approvals')return Response.json({items:[],waiting_for_me:0})
  return Response.json({}, {status:503})
 })
 vi.stubGlobal('fetch',fetcher)
 const view=render(<App/>)
 await screen.findByRole('main')
 const button=screen.getAllByRole('button',{name:language==='tr'?'Çıkış yap':'Sign out'})[0]
 return {view,button,fetcher}
}
for(const language of ['en','tr'] as const){
 it(language+' hides protected content and invalidates the token immediately while logout is pending',async()=>{
  const pending=deferred()
  const {button,fetcher}=await mount(language,pending.promise)
  fireEvent.click(button)
  expect(screen.queryByRole('main')).toBeNull()
  expect(getAccessToken()).toBe('')
  expect(fetcher.mock.calls.filter(([url])=>url==='/api/v1/auth/logout')).toHaveLength(1)
  await act(async()=>pending.resolve(new Response(null,{status:204})))
  expect(document.querySelector('form.login-card')).not.toBeNull()
  expect(screen.queryByRole('main')).toBeNull()
  expect(sessionStorage.getItem('sentinel-local-logout')).toBeNull()
 })
 it(language+' labels failed server logout honestly and prevents silent restoration on same-tab reload',async()=>{
  const pending=deferred()
  const {view,button,fetcher}=await mount(language,pending.promise)
  fireEvent.click(button)
  expect(screen.queryByRole('main')).toBeNull()
  await act(async()=>pending.resolve(Response.json({}, {status:503})))
  const notice=language==='tr'?'Sunucu çıkışı doğrulanamadı':'Server sign-out was not confirmed'
  expect(screen.getByText(notice,{exact:false})).toBeTruthy()
  expect(document.querySelector('form.login-card')).not.toBeNull()
  expect(sessionStorage.getItem('sentinel-local-logout')).toBe('1')
  const initialCount=fetcher.mock.calls.filter(([url])=>url==='/api/v1/auth/refresh').length
  view.unmount()
  await act(async()=>{render(<App/>)})
  expect(document.querySelector('form.login-card')).not.toBeNull()
  expect(screen.queryByRole('main')).toBeNull()
  expect(fetcher.mock.calls.filter(([url])=>url==='/api/v1/auth/refresh')).toHaveLength(initialCount)
  expect(getAccessToken()).toBe('')
 })
}
