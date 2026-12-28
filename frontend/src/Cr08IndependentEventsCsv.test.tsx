import {act, cleanup, fireEvent, render, screen, waitFor} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'

afterEach(()=>{
  cleanup();vi.restoreAllMocks();vi.unstubAllGlobals();localStorage.clear()
  history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')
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

const actor={id:'10000000-0000-4000-8000-000000000001',organization_id:'10000000-0000-4000-8000-000000000002',
  email:'synthetic-reader@example.invalid',full_name:'Synthetic reader',roles:['analyst'],is_active:true}
const words={
  en:{chart:'Event analysis',time:'Time range',severity:'Filter by severity',csv:'Export CSV',
    loading:'Loading chart',error:'Chart data unavailable',stale:'Last confirmed chart',
    device:'Device',code:'Event code',ip:'Source IP'},
  tr:{chart:'Olay analizi',time:'Zaman aralığı',severity:'Öneme göre filtrele',csv:'CSV olarak dışa aktar',
    loading:'Grafik yükleniyor',error:'Grafik verisi alınamadı',stale:'Son doğrulanan grafik',
    device:'Cihaz',code:'Olay kodu',ip:'Kaynak IP adresi'},
} as const
function row(id:string,host:string,time:number,severity='high'){
  return {id,host_id:host,event_time:new Date(time).toISOString(),event_type:'net.conn',
    severity,src_ip:'192.0.2.41',dst_ip:'198.51.100.19',src_port:31000,dst_port:443,
    attributes:{protocol:'tcp',username:'synthetic, "reader"'}}
}
function page(items:ReturnType<typeof row>[],total:number){
  return Response.json({items,total,page:1,page_size:100})
}
for(const language of ['en','tr'] as const){
  it(language+' exports the exact latest page after a range+severity race, not loading/error scopes',async()=>{
    const t=words[language], file=capture()
    const now=Date.now()
    const old=[row('old-a','outside-old',now-20*86400000),
      row('old-b','outside-medium',now-30*86400000,'medium')]
    const first=deferred(), second=deferred(), current=deferred(), invalid=deferred()
    const calls:{hours:number,severity:string,until:number}[]=[]
    const unexpected:string[]=[]
    localStorage.setItem('sentinel-language',language)
    history.replaceState(null,'','#/events')
    vi.stubGlobal('fetch',vi.fn(async(path:string,init?:RequestInit)=>{
      const method=init?.method??'GET'
      if(path==='/api/v1/auth/refresh'&&method==='POST')return Response.json({access_token:'synthetic-only',user:actor})
      if(method!=='GET'||!path.startsWith('/api/v1/')){
        unexpected.push(method+' '+path);throw Error('Forbidden request in synthetic fixture')
      }
      if(path.startsWith('/api/v1/events?')){
        const params=new URLSearchParams(path.split('?')[1])
        expect(params.get('page_size')).toBe('100')
        if(!params.has('from'))return page(old,9)
        const until=Date.parse(params.get('to')!)
        const hours=(until-Date.parse(params.get('from')!))/3600000
        const severity=params.get('severity')??''
        calls.push({hours,severity,until})
        if(hours===168&&!severity)return first.promise
        if(hours===168&&severity==='high')return second.promise
        if(hours===1&&severity==='high')return current.promise
        if(hours===24&&severity==='high')return invalid.promise
        if(hours===24&&!severity)return page([],0)
        unexpected.push(path);return Response.json({}, {status:503})
      }
      if(path==='/api/v1/detections?page_size=30')return Response.json({items:[],total:0})
      if(path==='/api/v1/cases/pending-approvals')return Response.json({items:[],waiting_for_me:0})
      return Response.json({}, {status:503})
    }))
    render(<App/>)
    const chart=await screen.findByRole('region',{name:t.chart})
    await waitFor(()=>expect(chart.textContent).toContain('2 / 9'))
    const range=screen.getByLabelText(t.time)
    const severity=screen.getByLabelText(t.severity)
    const csv=screen.getByRole('button',{name:t.csv})
    const choose=(value:string)=>fireEvent.change(range,{target:{value}})
    const level=(value:string)=>fireEvent.change(severity,{target:{value}})
    const pending:{disabled:boolean,created:number}[]=[]
    function probe(){
      const before=file.blobs.length, disabled=csv.matches(':disabled')
      fireEvent.click(csv)
      pending.push({disabled,created:file.blobs.length-before})
      expect(chart.textContent).toContain(t.loading)
    }
    choose('7d')
    await waitFor(()=>expect(calls).toHaveLength(1))
    probe()
    level('high')
    await waitFor(()=>expect(calls).toHaveLength(2))
    probe()
    choose('1h')
    await waitFor(()=>expect(calls).toHaveLength(3))
    probe()
    expect(calls.map(({hours,severity})=>[hours,severity])).toEqual([[168,''],[168,'high'],[1,'high']])
    const winner=[
      row('winner-a','latest, "alpha"',calls[2].until-60000),
      row('winner-b','latest-beta',calls[2].until-120000),
    ]
    await act(async()=>current.deliver(page(winner,6)))
    await waitFor(()=>expect(chart.textContent).toContain('2 / 6'))
    // Late success and late error must not replace the current verified scope.
    await act(async()=>second.deliver(page([row('late','outdated-success',calls[1].until-7200000)],11)))
    await act(async()=>first.deliver(Response.json({}, {status:503})))
    expect(chart.textContent).toContain('2 / 6')
    expect(chart.textContent).not.toContain(t.stale)
    expect(chart.textContent).not.toContain(t.error)
    for(const item of winner)expect(document.body.textContent).toContain(item.host_id)
    expect(document.body.textContent).not.toMatch(/outdated-success|outside-old|outside-medium/)
    const buckets=[...chart.querySelectorAll('figure li span')].map(el=>Number(el.textContent))
    expect(buckets).toHaveLength(12)
    expect(buckets.reduce((sum,n)=>sum+n,0)).toBe(winner.length)
    const beforeCurrent=file.blobs.length
    expect(csv.matches(':disabled')).toBe(false)
    fireEvent.click(csv)
    expect(file.blobs.length).toBe(beforeCurrent+1)
    const table=await cells(file.blobs[beforeCurrent])
    expect(table).toHaveLength(winner.length+1)
    expect(table[0]).toHaveLength(14)
    expect(table[0][4]).toBe(t.device)
    expect(table[0][2]).toBe(t.code)
    expect(table[0][5]).toBe(t.ip)
    expect(table.slice(1).map(line=>[line[2],line[4],line[5],line[6],line[10],line[12]]))
      .toEqual(winner.map(item=>[item.event_type,item.host_id,item.src_ip,String(item.src_port),
        item.attributes.protocol,item.attributes.username]))
    expect(file.names[beforeCurrent]).toMatch(/^sentinelai-events-\d{4}-\d{2}-\d{2}\.csv$/)
    choose('24h')
    await waitFor(()=>expect(calls).toHaveLength(4))
    probe()
    await act(async()=>invalid.deliver(page(winner,1))) // invalid total < loaded row count
    await waitFor(()=>expect(chart.textContent).toContain(t.error))
    expect(csv.matches(':disabled')).toBe(true)
    expect(chart.textContent).not.toContain('2 / 6')
    const afterError=file.blobs.length
    fireEvent.click(csv)
    expect(file.blobs).toHaveLength(afterError)
    level('')
    await waitFor(()=>expect(chart.textContent).toContain('0 / 0'))
    expect(csv.matches(':disabled')).toBe(true)
    expect(chart.querySelector('figure')).toBeNull()
    expect(unexpected).toEqual([])
    expect(pending).toEqual(Array.from({length:4},()=>({disabled:true,created:0})))
    expect(file.blobs).toHaveLength(1)
  })
}
