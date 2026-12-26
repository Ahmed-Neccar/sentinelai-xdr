import {useEffect,useState,useRef} from 'react'

export function uniqueEvents<T extends Record<string,any>>(rows:T[]){
  const seen=new Set()
  return rows.filter(row=>{
    const key=row.id??row.event_id
    if(key==null)return true
    if(seen.has(key))return false
    seen.add(key)
    return true
  })
}

export function useFeed(active:boolean,load:(silent?:boolean)=>Promise<void>,failed:boolean,tr:boolean,cancel:()=>void){
  const [paused,pause]=useState(false)
  const [latency,setLatency]=useState<number>()
  const [disconnected,setDisconnected]=useState(false)
  const [retry,reconnect]=useState(0)
  const invalidate=useRef(cancel)
  invalidate.current=cancel
  useEffect(()=>{
    if(!active||paused)return
    let stopped=false
    let timer:number
    async function refresh(silent=false){
      const start=Date.now()
      try{
        await load(silent)
        if(!stopped)setDisconnected(false)
      }catch{
        if(!stopped)setDisconnected(true)
      }
      if(stopped)return
      setLatency(Date.now()-start)
      timer=window.setTimeout(()=>void refresh(true),5000)
    }
    void refresh()
    return ()=>{
      stopped=true
      clearTimeout(timer)
      invalidate.current()
    }
  },[active,paused,load,retry])
  if(!active)return null
  return <div style={{display:'flex',alignItems:'center',flexWrap:'wrap',gap:8}}>
    <span role="status">{paused?(tr?'Duraklatıldı':'Paused'):(failed||disconnected)?(tr?'Yeniden bağlanılıyor':'Reconnecting'):(tr?'Canlı':'Live')}</span>
    <span>{tr?'İstek süresi':'Request latency'} {latency??'—'} ms</span>
    <button className="secondary" onClick={()=>pause(!paused)}>{paused?(tr?'Sürdür':'Resume'):(tr?'Duraklat':'Pause')}</button>
    {(failed||disconnected)&&!paused&&<button className="secondary" onClick={()=>reconnect(n=>n+1)}>{tr?'Yeniden bağlan':'Reconnect'}</button>}
  </div>
}
