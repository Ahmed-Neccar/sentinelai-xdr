import {cleanup, render, screen, within} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import CloudConnectors from '../../CloudConnectors'

afterEach(cleanup)
const sources=[
  {id:'source-a',name:'Renamed cloud source',source_type:'azure_activity',config:{connector_managed:true}},
  {id:'source-b',name:'Cloud: Alpha',source_type:'azure_activity',config:{connector_managed:true}},
]
const job=(id:string, accepted:number, adapter='azure_activity')=>({data_source_id:id, adapter, original_filename:'cloud-connector-'+adapter+'.json',created_at:'2026-12-01T00:00:00Z', stats:{accepted}})
it.each(['en','tr'] as const)('uses stable source identity, not current source name, %s',async language=>{
  const api=vi.fn(async (path:string)=>{
    if(path==='/cloud-connectors')return [
       {id:'connector-a',data_source_id:'source-a',name:'Alpha',provider:'azure_activity',enabled:true,status:'healthy'},
       {id:'connector-b',data_source_id:'source-b',name:'Beta',provider:'azure_activity',enabled:true,status:'healthy'},
    ]
    if(path.startsWith('/data-sources'))return {items:sources}
    if(path.startsWith('/ingest/jobs'))return {items:[job('source-b',99),job('source-a',17)]}
    throw new Error('unexpected request')
  })
  render(<CloudConnectors user={{roles:['analyst']}} language={language} setError={vi.fn()} apiRequest={api}/>)
  const a=(await screen.findByText('Alpha')).closest('tr')!
  const b=(await screen.findByText('Beta')).closest('tr')!
  expect(await within(a).findByText('17')).toBeTruthy()
  expect(within(b).getByText('99')).toBeTruthy()
  expect(within(a).queryByText('99')).toBeNull()
})

it.each(['en','tr'] as const)('does not infer provenance from names or mismatched provider, %s', async language=>{
  const api=vi.fn(async(path:string)=>{
    if(path==='/cloud-connectors')return [
      {id:'missing-id',name:'Alpha',provider:'azure_activity',enabled:true,status:'healthy'},
      {id:'wrong-provider',data_source_id:'source-b',name:'Beta',provider:'aws_cloudtrail',enabled:true,status:'healthy'},
    ]
    if(path.startsWith('/data-sources'))return {items:sources}
    if(path.startsWith('/ingest/jobs'))return {items:[job('source-b',99)]}
    throw new Error('unexpected request')
  })
  render(<CloudConnectors user={{roles:['analyst']}} language={language} setError={vi.fn()} apiRequest={api}/>)
  const a=(await screen.findByText('Alpha')).closest('tr')!
  const b=(await screen.findByText('Beta')).closest('tr')!
  const noMatch=language==='tr'?'Son kayıtlarda eşleşme yok':'No matching recent job'
  expect(await within(a).findByText(noMatch)).toBeTruthy()
  expect(within(b).getByText(noMatch)).toBeTruthy()
  expect(screen.queryByText('99')).toBeNull()
})
