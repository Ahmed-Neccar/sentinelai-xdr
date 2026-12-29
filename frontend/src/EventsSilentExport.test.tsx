import {afterEach, expect, it, vi} from 'vitest'
import {act, cleanup, fireEvent, render, screen} from '@testing-library/react'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'

// Supply the app's initial session in memory. Only GETs reach the synthetic transport.
vi.mock('./services/http', async importOriginal => {
  const http = await importOriginal<typeof import('./services/http')>()
  return {...http, api:(path:string, init?:RequestInit) => path === '/auth/refresh'
    ? Promise.resolve({access_token:'fixture',user:{
      id:'00000000-0000-4000-8000-000000000001',organization_id:'00000000-0000-4000-8000-000000000002',
      email:'fixture@example.invalid',full_name:'Fixture',roles:['analyst'],is_active:true,
    }}) : http.api(path,init)}
})

afterEach(()=>{
  cleanup()
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  localStorage.clear()
  history.replaceState(null,'','#/')
  setAccessToken('')
  setHttpLanguage('en')
})

const tick = (ms=0) => act(async()=>{await vi.advanceTimersByTimeAsync(ms)})
const page = (host:string,total:number) => Response.json({page:1,page_size:100,total,items:[{
  id:'00000000-0000-4000-8000-000000000003',event_time:'2026-12-28T09:00:00Z',
  event_type:'net.conn',severity:'informational',host_id:host,attributes:{},
}]})
function read(blob:Blob) {
  return new Promise<string>((resolve,reject)=>{
    const reader=new FileReader()
    reader.onload=()=>resolve(String(reader.result))
    reader.onerror=()=>reject(reader.error)
    reader.readAsText(blob)
  })
}

for(const mode of ['503','invalid']){
  it.each(['tr','en'])('retains a failed same-scope snapshot without exporting it as fresh: '+mode+' (%s)',async language=>{
    vi.useFakeTimers()
    localStorage.setItem('sentinel-language',language)
    history.replaceState(null,'','#/events')
    const tr=language==='tr'
    const paths:string[]=[]
    const files:Blob[]=[]
    const methods:string[]=[]
    vi.stubGlobal('URL',class extends URL {
      static createObjectURL(blob:Blob){files.push(blob);return 'blob:synthetic'}
      static revokeObjectURL(){}
    })
    vi.spyOn(HTMLAnchorElement.prototype,'click').mockImplementation(()=>{})
    vi.stubGlobal('fetch',vi.fn(async(url:string,init?:RequestInit)=>{
      methods.push(init?.method??'GET')
      if(url.startsWith('/api/v1/events?')){
        paths.push(url)
        if(paths.length===1)return page('prior-host',8)
        if(paths.length===2)return mode==='503'?Response.json({},{status:503}):page('invalid-host',0)
        return page('recovered-host',2)
      }
      if(url.includes('/detections?'))return Response.json({items:[],total:0})
      if(url.endsWith('/cases/pending-approvals'))return Response.json({items:[],waiting_for_me:0})
      return Response.json({},{status:503})
    }))
    render(<App/>)
    await tick()
    const chart=screen.getByRole('region',{name:tr?'Olay analizi':'Event analysis'})
    const csv=screen.getByRole('button',{name:tr?'CSV olarak dışa aktar':'Export CSV'}) as HTMLButtonElement
    const rows=()=>document.querySelector('.data-panel tbody')?.textContent
    const stale=tr?'Son doğrulanan grafik':'Last confirmed chart'
    expect(chart.textContent).toContain('1 / 8')
    fireEvent.click(csv)
    expect(files).toHaveLength(1)
    await tick(5000)
    expect(chart.textContent).toContain(stale)
    expect(chart.textContent).toContain('1 / 8')
    expect(rows()).toContain('prior-host')
    expect(screen.getByText(/Liste güncellenemedi|Could not update the list/)).toBeTruthy()
    fireEvent.click(csv)
    const staleFiles=files.splice(1)
    await tick(5000)
    expect(paths).toEqual([paths[0],paths[0],paths[0]])
    expect(new Set(methods)).toEqual(new Set(['GET']))
    expect(chart.textContent).not.toContain(stale)
    expect(chart.textContent).toContain('1 / 2')
    expect(rows()).toContain('recovered-host')
    expect(csv.disabled).toBe(false)
    fireEvent.click(csv)
    vi.useRealTimers()
    expect(files).toHaveLength(2)
    expect(await read(files[0])).toContain('prior-host')
    const recovered=await read(files[1])
    expect(recovered).toContain('recovered-host')
    expect(recovered).not.toMatch(/prior-host|invalid-host/)
    expect(await Promise.all(staleFiles.map(read))).toEqual([])
  })
}
