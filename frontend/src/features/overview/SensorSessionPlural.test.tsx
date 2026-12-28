import { act, cleanup, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import BentoOverview from './BentoOverview'

vi.mock('../../SystemHealth', () => ({ default: () => null }))
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers() })

const cases = [
  {language:'en' as const, sessions:0, label:'0 registered sensor sessions'},
  {language:'en' as const, sessions:1, label:'1 registered sensor session'},
  {language:'en' as const, sessions:2, label:'2 registered sensor sessions'},
  {language:'tr' as const, sessions:0, label:'0 kayıtlı sensör oturumu'},
  {language:'tr' as const, sessions:1, label:'1 kayıtlı sensör oturumu'},
  {language:'tr' as const, sessions:2, label:'2 kayıtlı sensör oturumu'},
  {language:'en' as const, sessions:null, label:'— registered sensor sessions'},
  {language:'tr' as const, sessions:null, label:'— kayıtlı sensör oturumu'},
]
it.each(cases)('renders $language registered count $sessions grammatically and without false zero', async ({language,sessions,label}) => {
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    if(url.endsWith('/dashboard/summary')) return Response.json({event_count:0,detection_count:0,open_cases:0,ingestion:{queued:0}})
    if(url.includes('/ingest/live/sessions?')) return sessions===null
      ? new Response('',{status:503})
      : Response.json(Array.from({length:sessions},(_,i)=>({id:'synthetic-'+i,state:'online',source_name:'fixture'})))
    if(url.endsWith('/ready')) return Response.json({status:'ok'})
    return Response.json({items:[],total:0})
  }))
  render(<BentoOverview language={language} setSection={vi.fn()} setError={vi.fn()}/>)
  await act(async()=>{})
  expect(screen.getByText(label,{exact:true})).toBeTruthy()
  if(sessions===null) expect(screen.queryByText(language==='tr'?'0 kayıtlı sensör oturumu':'0 registered sensor sessions',{exact:true})).toBeNull()
})
