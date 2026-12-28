import {act, cleanup, fireEvent, render, screen, waitFor} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import SummaryReports from './SummaryReports'
import {setAccessToken, setHttpLanguage} from './services/http'

afterEach(async()=>{
  cleanup()
  // report() schedules revocation at 1000 ms; keep the mock alive until those timers finish.
  await new Promise(resolve=>setTimeout(resolve,1050))
  vi.restoreAllMocks();vi.unstubAllGlobals();setAccessToken('');setHttpLanguage('en')
})
// Capture only local Blob output; never navigate or write files.
function capture() {
  const blobs: Blob[] = []
  const names: string[] = []
  vi.stubGlobal('URL', class extends URL {
    static createObjectURL(blob: Blob) { blobs.push(blob); return 'blob:synthetic-csv' }
    static revokeObjectURL() {}
  })
  vi.spyOn(HTMLAnchorElement.prototype,'click').mockImplementation(function(this:HTMLAnchorElement){
    names.push(this.download)
  })
  return {blobs,names}
}
function asText(blob:Blob) {
  return new Promise<string>((resolve,reject)=>{
    const reader=new FileReader()
    reader.onload=()=>resolve(String(reader.result))
    reader.onerror=()=>reject(reader.error)
    reader.readAsText(blob)
  })
}
// Independent parser for quoted cells, including escaped quote/comma; no product serializer.
async function cells(blob:Blob) {
  expect(blob.type).toBe('text/csv;charset=utf-8')
  const raw=(await asText(blob)).replace(/^\uFEFF/,'')
  return raw.split('\r\n').map(line=>{
    const found=[...line.matchAll(/"((?:[^"]|"")*)"(?:,|$)/g)]
    expect(found.map(m=>m[0]).join('')).toBe(line)
    return found.map(m=>m[1].replace(/""/g,'"'))
  })
}
function deferred() {
  let deliver!:(response:Response)=>void
  const promise=new Promise<Response>(resolve=>{deliver=resolve})
  return {promise,deliver}
}

const labels={
  en:{header:['Metric','Value'],metrics:['Events','Detections','Open cases'],limit:'Limitations',
    error:'Summary unavailable. Retry.'},
  tr:{header:['Ölçüm','Değer'],metrics:['Olaylar','Tespitler','Açık vakalar'],limit:'Sınırlamalar',
    error:'Özet alınamadı. Tekrar deneyin.'},
} as const
const valid={generated_at:'2026-12-28T05:00:00Z',event_count:19,detection_count:7,open_cases:2,
  severity_distribution:{high:2,medium:0,low:5}}
const zero={generated_at:'2026-12-28T05:01:00Z',event_count:0,detection_count:0,open_cases:0,
  severity_distribution:{}}
function mount(language:'en'|'tr',replies:(Response|Promise<Response>)[]){
  const pending=[...replies]
  const fetcher=vi.fn(async(path:string,init?:RequestInit)=>{
    expect(path).toBe('/api/v1/reports/summary')
    expect(init?.method??'GET').toBe('GET')
    expect(pending.length).toBeGreaterThan(0)
    return await pending.shift()!
  })
  vi.stubGlobal('fetch',fetcher)
  render(<SummaryReports tr={language==='tr'} roles={['auditor']}/>)
  return fetcher
}
async function finish(csv:HTMLElement) {
  await waitFor(()=>expect(csv.matches(':disabled')).toBe(false))
}
async function checkFile(blob:Blob,language:'en'|'tr',snapshot:typeof valid|typeof zero){
  const l=labels[language]
  const rows=await cells(blob)
  expect(rows).toHaveLength(5)
  expect(rows.slice(0,4)).toEqual([l.header,
    [l.metrics[0],String(snapshot.event_count)],
    [l.metrics[1],String(snapshot.detection_count)],
    [l.metrics[2],String(snapshot.open_cases)]])
  expect(rows[4][0]).toBe(l.limit)
  expect(rows[4][1].length).toBeGreaterThan(20)
  expect(Number(rows[2][1])).toBe(Object.values(snapshot.severity_distribution)
    .reduce<number>((total,count)=>total+Number(count),0))
}
for(const language of ['en','tr'] as const){
  it(language+' actual summary CSV bytes refuse malformed or contradictory JSON, then recover',async()=>{
    const file=capture()
    const bad=[
      {...valid,detection_count:6},
      {...valid,severity_distribution:{high:-1,medium:0,low:8}},
      {...valid,severity_distribution:[2,5]},
      {...valid,severity_distribution:{high:2.5,low:4.5}},
    ]
    const request=mount(language,[...bad.map(row=>Response.json(row)),Response.json(valid),Response.json(zero)])
    const csv=screen.getByRole('button',{name:'CSV'})
    const rejected:{downloaded:number,error:string|null}[]=[]
    for(let i=0;i<bad.length;i++){
      const before=file.blobs.length
      fireEvent.click(csv)
      await finish(csv)
      rejected.push({downloaded:file.blobs.length-before,error:screen.queryByRole('alert')?.textContent??null})
    }
    const baseline=file.blobs.length
    fireEvent.click(csv)
    await finish(csv)
    await checkFile(file.blobs[baseline],language,valid)
    expect(screen.queryByRole('alert')).toBeNull()
    fireEvent.click(csv)
    await finish(csv)
    await checkFile(file.blobs[baseline+1],language,zero)
    expect(request).toHaveBeenCalledTimes(6)
    expect(file.names.slice(baseline)).toEqual(['SentinelAI.csv','SentinelAI.csv'])
    expect(rejected).toEqual(bad.map(()=>({downloaded:0,error:labels[language].error})))
    expect(file.blobs).toHaveLength(2)
  })
  it(language+' prevents duplicate summary downloads during GET and HTTP error; retry is coherent',async()=>{
    const file=capture(), hold=deferred()
    const request=mount(language,[hold.promise,Response.json({}, {status:503}),Response.json(zero)])
    const csv=screen.getByRole('button',{name:'CSV'})
    fireEvent.click(csv)
    expect(csv.matches(':disabled')).toBe(true)
    fireEvent.click(csv)
    expect(file.blobs).toHaveLength(0)
    expect(request).toHaveBeenCalledTimes(1)
    await act(async()=>hold.deliver(Response.json(valid)))
    await finish(csv)
    await checkFile(file.blobs[0],language,valid)
    fireEvent.click(csv)
    await finish(csv)
    expect(file.blobs).toHaveLength(1)
    expect(screen.getByRole('alert').textContent).toBe(labels[language].error)
    fireEvent.click(csv)
    await finish(csv)
    await checkFile(file.blobs[1],language,zero)
    expect(screen.queryByRole('alert')).toBeNull()
    expect(request).toHaveBeenCalledTimes(3)
    expect(file.names).toEqual(['SentinelAI.csv','SentinelAI.csv'])
  })
}
