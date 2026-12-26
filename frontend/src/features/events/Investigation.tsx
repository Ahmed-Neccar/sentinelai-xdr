import {createContext,useContext,useEffect,useRef,useState,type ReactNode} from 'react'
import {links} from '../../Operations'
import './Investigation.css'

type Row=Record<string,any>
function account(row:Row){
  const name=row.attributes?.username
  return typeof name==='string'?name.trim():''
}
type Filters={pair:string,mode:number,query:string,node:string,page:number}
const initial={pair:"",mode:0,query:'',node:'',page:0}
const Session=createContext<{current:Filters}|null>(null)

export function InvestigationSession({children}:{children:ReactNode}){
  const memory=useRef(initial)
  return <Session.Provider value={memory}>{children}</Session.Provider>
}

type Props={rows:Row[],tr:boolean,inspect:(row:Row)=>void,loading?:boolean,failed?:boolean}

export default function Investigation({rows,tr,inspect,loading,failed}:Props){
  const t=(en:string,local:string)=>tr?local:en
  const memory=useContext(Session)
  const saved=memory?.current??initial
  const [pair,setPair]=useState(saved.pair)
  const [mode,setMode]=useState(saved.mode)
  const [query,setQuery]=useState(saved.query)
  const [node,setNode]=useState(saved.node)
  const [page,setPage]=useState(saved.page)
  useEffect(()=>{
    if(memory) memory.current={pair,mode,query,node,page}
  },[memory,pair,mode,query,node,page])
  const search=useRef<HTMLInputElement>(null)
  const names=[t('Network map','Ağ haritası'),t('Event relationships','Olay ilişkileri'),t('Timeline','Zaman çizelgesi'),t('Table','Tablo')]
  const reset=()=>{setPair("");setQuery('');setNode('');setPage(0)}
  const needle=query.trim().toLowerCase()
  const candidates=rows.filter(r=>{
    const fields=[r.host_id,r.src_ip,r.dst_ip,account(r),r.event_type,r.id,r.event_id,r.severity,r.event_time,r.src_port,r.dst_port,r.attributes?.protocol]
    return (!node||fields.slice(0,4).includes(node))&&(!needle||fields.some(x=>String(x??'').toLowerCase().includes(needle)))
  }).sort((a,b)=>(Date.parse(a.event_time)||0)-(Date.parse(b.event_time)||0))
  const routes=links(candidates)
  const routeKey=(src:string,dst:string)=>JSON.stringify([src,dst])
  const matches=pair?candidates.filter(r=>routeKey(r.src_ip,r.dst_ip)===pair):candidates
  const edges=pair?routes.filter(e=>routeKey(e.src,e.dst)===pair):routes
  const help=useRef<HTMLDetailsElement>(null)
  const data=mode===1?matches.filter(r=>r.host_id||r.src_ip||r.dst_ip||account(r)):matches
  const count=mode===0?edges.length:data.length
  const current=Math.min(page,Math.max(0,Math.ceil(count/10)-1))
  const start=current*10
  const slice=data.slice(start,start+10)
  const graph=mode===0?edges.slice(start,start+10).map(e=>({left:e.src,right:e.dst,row:e.sample,title:'× '+e.count})):
    slice.map(r=>({left:r.host_id||r.src_ip||r.dst_ip||account(r),right:account(r)&&(r.host_id||r.src_ip||r.dst_ip)?account(r):r.host_id?(r.dst_ip||r.src_ip):(r.src_ip&&r.dst_ip),row:r,title:r.event_type||r.id||r.event_id}))
  const left=[...new Set(graph.map(e=>e.left))]
  const right=[...new Set(graph.map(e=>e.right).filter(Boolean))]
  const select=(value:string)=>{setNode(value===node?'':value);setPage(0)}
  const time=(r:Row)=>Number.isFinite(Date.parse(r.event_time))?new Date(r.event_time).toLocaleString(tr?'tr':'en'):'—'
  return <details className="ops-board investigation" onKeyDown={e=>{
    if(e.ctrlKey||e.altKey||e.metaKey||e.nativeEvent.isComposing||e.target instanceof HTMLSelectElement)return
    if(e.key==='Escape'){reset();search.current?.focus()}
    if(e.target===search.current)return
    if(e.key==='?'&&help.current){
      e.preventDefault()
      e.currentTarget.open=true
      help.current.open=!help.current.open
      help.current.querySelector('summary')?.focus()
    }
    if(e.key==='/'||['1','2','3','4'].includes(e.key))e.currentTarget.open=true
    if(e.key==='/'){e.preventDefault();search.current?.focus()}
    if(['1','2','3','4'].includes(e.key)){
      const next=Number(e.key)-1
      setMode(next)
      setPage(0)
      e.currentTarget.querySelectorAll<HTMLButtonElement>('[role=group] button')[next]?.focus()
    }
  }}>
    <summary>{t('Investigate events','Olayları incele')} · {rows.length}</summary>
    <div role="group" aria-label={t('View','Görünüm')}>{names.map((name,i)=><button key={name} aria-pressed={mode===i} onClick={()=>{setMode(i);setPage(0)}}>{i+1} · {name}</button>)}</div>
    <input ref={search} type="search" aria-label={t('Search loaded events','Yüklü olaylarda ara')} placeholder={t('/ Search IP, host, event','/ IP, cihaz, olay ara')} value={query} onChange={e=>{setQuery(e.target.value);setPage(0)}}/>
    <label className="route-filter">{t('Directed connection','Yönlü bağlantı')}
      <select value={pair} onChange={e=>{setPair(e.target.value);setPage(0)}}>
        <option value="">{t('All events','Tüm olaylar')}</option>
        {pair&&!routes.some(e=>routeKey(e.src,e.dst)===pair)&&
          <option value={pair}>{JSON.parse(pair).join(' → ')} (0)</option>}
        {routes.map(({src,dst,count})=>{
          const key=routeKey(src,dst)
          return <option key={key} value={key}>{src} → {dst} ({count})</option>
        })}
      </select>
    </label>
    <button onClick={reset}>{node} × {t('Clear local filters','Yerel filtreleri temizle')}</button>
    <details ref={help}><summary>{t('Help and shortcuts','Yardım ve kısayollar')}</summary>
      <p>{t('Press ? for help. Search by port or protocol. Choose a directed connection to follow all its events across views. The map count opens the earliest sample.',
        'Yardım için ? tuşuna basın. Port veya protokol arayın. Bir yönlü bağlantı seçerek tüm olaylarını görünümler arasında izleyin. Haritadaki sayı ilk örneği açar.')}</p>
      {t('Within this panel use / to search, 1–4 to switch views and Esc to clear. Select a node to filter or the center to inspect evidence. The map groups source → destination. Relationships link hosts, events and reported users. Use the table for all addresses. The table lists matching records.','Panelde / ile ara, 1–4 ile görünüm değiştir, Esc ile temizle. Düğüm seçerek filtrele, ortadaki kayıttan kanıtı aç. Harita kaynak → hedef çiftlerini gruplar. İlişkiler cihazı, olayı ve bildirilen kullanıcıyı bağlar. Tüm adresler tabloda. Tablo eşleşen kayıtları gösterir.')}
    </details>
    <p role="status">{loading?t('Loading events…','Olaylar yükleniyor…'):
      failed?t('Events unavailable. Retry with Refresh.','Olaylar alınamadı. Yenile ile tekrar deneyin.'):
      count? `${start+1}–${Math.min(start+10,count)} / ${count}`:
      !rows.length?t('No events loaded. Check the time range and refresh.','Olay yüklenmedi. Zaman aralığını kontrol edip yenileyin.'):
      !matches.length?t('No matches. Clear local filters.','Eşleşme yok. Yerel filtreleri temizleyin.'):
      t('Missing endpoints. Try the table.','Uç nokta bilgisi eksik. Tabloyu deneyin.')}</p>
    {count>0&&(mode<2?<div className="net-grid" style={{height:graph.length*62}}>
      <svg aria-hidden="true" width="100%" height="100%">{graph.map((e,i)=><g key={i} stroke="currentColor" opacity=".55">
        <line x1="18%" y1={31+62*left.indexOf(e.left)} x2="50%" y2={31+62*i}/>
        {e.right&&<line x1="50%" y1={31+62*i} x2="82%" y2={31+62*right.indexOf(e.right)}/>}
      </g>)}</svg>
      {[left,right].map((list,j)=>list.map((value,i)=><button key={j+value} title={value} aria-pressed={node===value} style={{top:i*62+8,left:j?'70%':'0%'}} onClick={()=>select(value)}>{value}</button>))}
      {graph.map((e,i)=><button key={i} aria-description={[e.left,e.right,time(e.row)].filter(Boolean).join(" → ")} title={time(e.row)} style={{top:i*62+8,left:'35%'}} onClick={()=>inspect(e.row)}>{e.title} {mode===0?'→':'· '+(e.row.id??e.row.event_id??start+i+1)}</button>)}
    </div>:mode===2?<ol className="event-track" start={start+1}>{slice.map((r,i)=><li key={r.id??r.event_id??i} style={{animationDelay:i*45+'ms'}}><button onClick={()=>inspect(r)}>{time(r)} · {r.event_type} · {r.host_id||r.src_ip} · {r.severity}</button></li>)}</ol>:
      <div className="table-wrap" role="region" aria-label={names[3]} tabIndex={0}><table><caption>{t('Matching events','Eşleşen olaylar')}</caption><thead><tr>{[t('Time','Zaman'),t('Event','Olay'),t('Severity','Önem'),t('Host','Cihaz'),t('User','Kullanıcı'),t('Source','Kaynak'),t('Destination','Hedef')].map(h=><th scope="col" key={h}>{h}</th>)}</tr></thead>
      <tbody>{slice.map((r,i)=><tr key={i}><td>{time(r)}</td><td><button onClick={()=>inspect(r)}>{r.event_type||'—'} · {r.id??r.event_id??start+i+1}</button></td><td>{r.severity||'—'}</td>{[r.host_id,account(r),r.src_ip,r.dst_ip].map((v,j)=><td key={j}>{v?<button aria-pressed={node===v} onClick={()=>select(v)}>{v}</button>:'—'}</td>)}</tr>)}</tbody></table></div>)}
    {count>10&&<><button disabled={!current} onClick={()=>setPage(current-1)}>{t('Previous','Önceki')}</button><button disabled={start+10>=count} onClick={()=>setPage(current+1)}>{t('Next','Sonraki')}</button></>}
  </details>
}
