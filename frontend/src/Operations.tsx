import {useEffect,useMemo,useRef,useState} from 'react'

export function Commands({choices,tr}:{choices:{name:string;run:()=>void}[];tr:boolean}){
  const modal=useRef<HTMLDialogElement>(null)
  const previous=useRef<HTMLElement|null>(null)
  const [query,search]=useState('')
  const matches=choices.filter(c=>c.name.toLowerCase().includes(query.trim().toLowerCase()))
  function open(){
    if(!modal.current || modal.current.open || document.querySelector('dialog[open],[aria-modal=true],.backdrop'))return
    previous.current=document.activeElement as HTMLElement
    search('')
    modal.current.showModal()
    modal.current.querySelector('input')?.focus()
  }
  useEffect(()=>{
    function shortcut(e:KeyboardEvent){
      if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&!e.isComposing){
        e.preventDefault()
        open()
      }
    }
    window.addEventListener('keydown',shortcut)
    return ()=>window.removeEventListener('keydown',shortcut)
  },[])
  function close(){
    modal.current?.close()
    if(previous.current?.isConnected)previous.current.focus()
  }
  const title=tr?'Komutlar':'Commands'
  return <><button aria-label={title} aria-keyshortcuts="Control+k Meta+k" onClick={open}>Ctrl/⌘ K</button>
    <dialog ref={modal} aria-label={title} className="ops-menu" onCancel={e=>{e.preventDefault();close()}}
      onKeyDown={e=>{
        if(e.key==='Escape'){e.preventDefault();close()}
        if(['ArrowDown','ArrowUp'].includes(e.key)){
          e.preventDefault()
          const nodes=Array.from(e.currentTarget.querySelectorAll<HTMLElement>('input,button'))
          nodes[(nodes.indexOf(e.target as HTMLElement)+(e.key==='ArrowDown'?1:-1)+nodes.length)%nodes.length].focus()
        }
      }}>
      <input aria-label={title} value={query} onChange={e=>search(e.target.value)}
        onKeyDown={e=>{if(e.key==='Enter'&&!e.nativeEvent.isComposing&&matches.length){e.preventDefault();close();matches[0].run()}}}/>
      {!matches.length&&<p role="status">{tr?'Sonuç yok':'No results'}</p>}
      {matches.map(c=><button className="secondary" key={c.name} onClick={()=>{close();c.run()}}>{c.name}</button>)}
      <button onClick={close}>Esc</button>
    </dialog></>
}

type Row=Record<string,any>
export function links(rows:Row[]){
  const edges=new Map<string,{src:string;dst:string;count:number;sample:Row}>()
  for(const row of rows){
    const src=row.src_ip, dst=row.dst_ip
    if(!src||!dst)continue
    const key=JSON.stringify([src,dst])
    const edge=edges.get(key)
    if(edge)edge.count++
    else edges.set(key,{src,dst,count:1,sample:row})
  }
  return [...edges.values()].sort((a,b)=>b.count-a.count)
}

export function Board({rows,events,roles,actor,inspect,tr}:{rows:Row[];events:boolean;roles:string[];actor:string;inspect:(r:Row)=>void;tr:boolean}){
  const [mine,setMine]=useState(false)
  const [ip,setIp]=useState('')
  const [page,setPage]=useState(0)
  const edges=useMemo(()=>events?links(rows):[],[rows,events])
  const canWork=roles.some(r=>['administrator','analyst'].includes(r))
  const label=(en:string,local:string)=>tr?local:en
  if(events){
    const visible=ip?edges.filter(e=>e.src===ip||e.dst===ip):edges
    const start=Math.min(page,Math.max(0,Math.ceil(visible.length/12)-1))*12
    const select=(v:string)=>{setIp(v);setPage(0)}
    return <details className="ops-board"><summary>{label('Network topology','Ağ topolojisi')} · {edges.length}</summary>
      {ip&&<p aria-live="polite">{ip} · {label('Sent','Gönderilen')} {visible.reduce((n,e)=>n+(e.src===ip?e.count:0),0)} · {label('Received','Alınan')} {visible.reduce((n,e)=>n+(e.dst===ip?e.count:0),0)} <button onClick={()=>select('')}>× {label('All','Tümü')}</button></p>}
      {visible.slice(start,start+12).map(e=><div key={JSON.stringify([e.src,e.dst])}>
        <button onClick={()=>select(e.src)}>{e.src}</button> → <button onClick={()=>select(e.dst)}>{e.dst}</button> × {e.count}
        <button onClick={()=>inspect(e.sample)}>{label('Sample event','Örnek olay')} · {e.sample.host_id||'—'}</button>
      </div>)}
      <button disabled={!start} onClick={()=>setPage(start/12-1)}>←</button>
      <span role="status">{Math.min(start+12,visible.length)} / {visible.length}</span>
      <button disabled={start+12>=visible.length} onClick={()=>setPage(start/12+1)}>→</button>
    </details>
  }
  const active=rows.filter(r=>['new','investigating'].includes(r.status))
  const queue=active.filter(r=>!mine||r.assigned_to===actor).sort((a,b)=>String(a.priority||'z').localeCompare(b.priority||'z'))
  const offset=Math.min(page,Math.max(0,Math.ceil(queue.length/10)-1))*10
  return <section className="ops-board">
    <strong>{label('Filtered cases','Filtrelenen vakalar')}</strong> · {label('Open','Açık')} {active.length} · P1 {active.filter(r=>r.priority==='p1').length} · {label('Unassigned','Atanmamış')} {active.filter(r=>!r.assigned_to).length}
    {canWork&&<details><summary>{label('Analyst queue','Analist kuyruğu')} · {queue.length}</summary>
      <label><input type="checkbox" checked={mine} onChange={e=>{setMine(e.target.checked);setPage(0)}}/>{label('Assigned to me','Bana atananlar')}</label>
      {queue.slice(offset,offset+10).map(r=><div key={r.id}><button onClick={()=>inspect(r)}>{r.priority} · {r.title}</button></div>)}
      <small role="status">{queue.length?offset+1+'–'+Math.min(queue.length,offset+10)+' / '+queue.length:label('No matching cases','Eşleşen vaka yok')}</small>
      {queue.length>10 && <nav aria-label={label('Queue pages','Kuyruk sayfaları')}>
        <button disabled={!offset} onClick={()=>setPage(offset/10-1)}>{label('Previous','Önceki')}</button>
        <button disabled={offset+10>=queue.length} onClick={()=>setPage(offset/10+1)}>{label('Next','Sonraki')}</button>
      </nav>}
    </details>}
  </section>
}
