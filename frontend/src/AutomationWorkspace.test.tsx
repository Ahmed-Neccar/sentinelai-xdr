import {afterEach, expect, it, vi} from 'vitest'
import {cleanup, fireEvent, render, screen, waitFor} from '@testing-library/react'
import App from './App'
import {api} from './services/http'
import {center} from './automation/automationTestFixtures'

const observed = vi.hoisted(() => vi.fn())
vi.mock('./automation/AutomationCenter', async importOriginal => {
  const {default: Center} = await importOriginal<typeof import('./automation/AutomationCenter')>()
  return {default: (props: Parameters<typeof Center>[0]) => {
    observed(props)
    return <Center {...props}/>
  }}
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  observed.mockClear()
  localStorage.clear()
  history.replaceState(null, '', '#/')
})

it('passes the workspace language and HTTP adapter to real AutomationCenter on language changes', async () => {
  localStorage.setItem('sentinel-language', 'en')
  history.replaceState(null, '', '#/automation')
  const actor = {id:'synthetic', organization_id:'synthetic-org', email:'fixture@example.invalid',
    full_name:'Fixture', roles:['analyst'], is_active:true}
  const request = vi.fn(async (url: string, init?: RequestInit) => {
    if (url === '/api/v1/auth/refresh') return Response.json({access_token:'synthetic-token', user:actor})
    if (url === '/api/v1/automation' && !init?.method)
      return Response.json(center({actor:actor.id,write:false}))
    return Response.json({}, {status:503})
  })
  vi.stubGlobal('fetch', request)
  render(<App/>)
  await screen.findByRole('heading', {name:'Automation center'})
  expect(observed).toHaveBeenLastCalledWith(expect.objectContaining({language:'en', apiRequest:api}))
  await waitFor(() => expect(request.mock.calls.find(([url])=>url === '/api/v1/automation')?.[1]?.headers)
    .toBeInstanceOf(Headers))
  expect((request.mock.calls.find(([url])=>url === '/api/v1/automation')![1]!.headers as Headers)
    .get('Authorization')).toBe('Bearer synthetic-token')
  fireEvent.change(screen.getByLabelText('Interface language'), {target:{value:'tr'}})
  await screen.findByRole('heading', {name:'Otomasyon merkezi'})
  expect(observed).toHaveBeenLastCalledWith(expect.objectContaining({language:'tr', apiRequest:api}))
  fireEvent.change(screen.getByLabelText('Arayüz dili'), {target:{value:'en'}})
  await screen.findByRole('heading', {name:'Automation center'})
  expect(observed).toHaveBeenLastCalledWith(expect.objectContaining({language:'en', apiRequest:api}))
  expect(request.mock.calls.filter(([url])=>url === '/api/v1/automation')).toHaveLength(1)
})
