import {useState,useMemo,useEffect,useRef} from 'react'

type Row = Record<string,any>
type User = {id:string;organization_id:string;roles:string[]}
type Query = {text:string;host:string;severity:string;kind:string}
type Saved = {owner:string;name:string;team:boolean;query:Query}
const empty = {text:'',host:'',severity:'',kind:''}
const sources = ['events','hosts','cases','detections']
const account = (r:Row)=>String(r.user_name || r.username || r.attributes?.user_name || r.attributes?.username || r.attributes?.user || '—')

// Shared by the UI and regression tests; callbacks are the actual state setters.
export function createExploreSearch(){
  const latestSearch={current:0}
  return {
    invalidate:()=>{latestSearch.current++},
    async search(load:(url:string)=>Promise<any>, rows:Row[], t:(tu:string,en:string)=>string,
      {status,wait,fail,update,stamp,expire}:{status:(v:string)=>void;wait:(v:boolean)=>void;fail:(v:boolean)=>void;update:(v:Row[])=>void;stamp:(v:number)=>void;expire:(v:boolean)=>void}){
      const request=++latestSearch.current
      status('')
      wait(true)
      const results=await Promise.allSettled(sources.map(async kind=>{
        const data=await load('/'+kind+'?page_size=100')
        return (Array.isArray(data)?data:data.items).map((row:Row)=>({...row,kind}))
      }))
      if(request!==latestSearch.current)return
      fail(results.some(r=>r.status==='rejected'))
      if(results.some(r=>r.status==='fulfilled')){
        update(results.flatMap(r=>r.status==='fulfilled'?r.value:[]))
        stamp(Date.now())
        expire(false)
      }else if(rows.length)expire(true)
      status(results.every(r=>r.status==='fulfilled')?t('Yüklendi','Loaded'):'')
      wait(false)
    }
  }
}

export function Timeline({events,tr=true}:{events:Row[],tr?:boolean}) {
  const [selected,select] = useState<string>()
  const rows = [...events].sort((a,b)=>Date.parse(a.event_time)-Date.parse(b.event_time))
  const active = rows.find(r=>String(r.id)===selected)
  if(!rows.length)return null
  return <section style={{overflowWrap:'anywhere'}}>
    <h3>{tr?'Olay zaman çizelgesi':'Event timeline'}</h3>
    <ol>{rows.map(r=><li key={r.id}><button type="button" aria-pressed={active===r}
      onClick={()=>select(active===r?undefined:String(r.id))}>{r.event_time} · {r.event_type} · {r.host_id}</button></li>)}</ol>
    {active&&<pre style={{whiteSpace:'pre-wrap'}}>{JSON.stringify(active,null,2)}</pre>}
    <details><summary>{tr?'İlişkiler':'Relationships'}</summary>
      <div style={{overflow:'auto'}}>
        <svg aria-hidden="true" width="720" height={rows.length*42}>
          {rows.map((r,i)=><g key={r.id} transform={'translate(0 '+(i*42+22)+')'}>
            <path d="M 10 0 H 490" stroke="currentColor"/>
            {[r.host_id,account(r),r.event_type+' #'+r.id].map((v,j)=>
              <g key={j} transform={'translate('+(10+j*240)+' 0)'}>
                <title>{String(v)}</title><circle r="5" fill="currentColor"/>
                <rect x="9" y="-15" width="206" height="30" rx="6" fill="#153452"/>
                <text x="15" y="5" fill="white" fontSize="13">{String(v??'—').slice(0,24)}</text>
              </g>)}
          </g>)}
        </svg>
        <table><caption>{tr?'Cihaz, kullanıcı ve olay ilişkileri':'Device, user and event relationships'}</caption>
          <thead><tr>{(tr?['Cihaz','Kullanıcı','Olay','Kimlik']:['Device','User','Event','ID']).map(h=><th scope="col" key={h}>{h}</th>)}</tr></thead>
          <tbody>{rows.map(r=><tr key={r.id}><td>{r.host_id??'—'}</td><td>{account(r)}</td><td>{r.event_type}</td><td>{r.id}</td></tr>)}</tbody>
        </table>
      </div>
    </details>
  </section>
}

export function Explore({user,load,tr=true}:{user:User;tr?:boolean;load:(url:string)=>Promise<any>}) {
  const t=(tu:string,en:string)=>tr?tu:en
  const key='explore.v1.'+user.organization_id
  const canShare=user.roles.some(role=>['administrator','analyst'].includes(role))
  const [q,set]=useState(empty)
  const [name,label]=useState('')
  const [team,share]=useState(false)
  const [message,status]=useState('')
  const [rows,update]=useState<Row[]>([])
  const [busy,wait]=useState(false)
  const searchController=useRef(createExploreSearch())
  useEffect(()=>()=>searchController.current.invalidate(),[])
  function read():Saved[]{
    const data=JSON.parse(localStorage.getItem(key)||'[]')
    if(!Array.isArray(data))throw Error()
    return data
  }
  const [saved,list]=useState<Saved[]>(()=>{try{return read()}catch{return []}})
  function save(remove=false){
    if(!name.trim()||(team&&!canShare))return
    try{
      const next=read().filter(s=>s.owner!==user.id||s.name!==name.trim())
      if(!remove)next.push({owner:user.id,name:name.trim(),team,query:q})
      localStorage.setItem(key,JSON.stringify(next))
      list(next)
      status(remove?t('Silindi','Deleted'):t('Kaydedildi','Saved'))
    }catch{status(t('Yerel kayıt başarısız','Local save failed'))}
  }
  const [page,go]=useState(0)
  const [failed,fail]=useState(false)
  const [loaded,stamp]=useState(0)
  const [old,expire]=useState(false)
  useEffect(()=>{
    if(!loaded)return
    const timer=setTimeout(()=>expire(true),60000)
    return ()=>clearTimeout(timer)
  },[loaded])
  useEffect(()=>go(0),[q,rows])
  const search=()=>searchController.current.search(load,rows,t,{status,wait,fail,update,stamp,expire})
  const index=useMemo(()=>rows.map(r=>JSON.stringify(r).toLowerCase()),[rows])
  const term=q.text.trim().toLowerCase()
  const hits=useMemo(()=>rows.filter((r,i)=>(!q.kind||q.kind===r.kind)&&(!q.host||q.host===r.host_id)&&
    (!q.severity||q.severity===r.severity)&&index[i].includes(term)),[rows,index,q,term])
  const last=Math.max(0,Math.ceil(hits.length/25)-1)
  const current=Math.min(page,last)
  const visible=hits.slice(current*25,current*25+25)
  return <details className="explore" style={{maxWidth:'100%',overflow:'auto'}}>
    <summary>{tr?'Global arama':'Global search'}</summary>
    <p>{tr?'Her kaynağın ilk sayfasında ara. Paylaşım bu tarayıcıda kuruluş içi simülasyondur.':'Search the first page of each source. Sharing is simulated locally for this organization in this browser.'}</p>
    <button disabled={busy} onClick={search}>{busy?t('Yükleniyor','Loading'):t('Kaynakları yükle','Load sources')}</button>
    <input placeholder={t('Ara','Search')} aria-label={t('Ara','Search')} value={q.text} onChange={e=>set({...q,text:e.target.value})}/>
    {(['kind','host','severity'] as const).map((field,i)=><select key={field} aria-label={field}
      value={q[field]} onChange={e=>set({...q,[field]:e.target.value})}>
      <option value="">{(tr?['Kaynak','Cihaz','Önem']:['Source','Host','Severity'])[i]}</option>
      {[...new Set([q[field],...(field==='kind'?sources:rows.map(r=>r[field==='host'?'host_id':field]))])].filter(Boolean).map(v=><option key={v}>{v}</option>)}
    </select>)}
    <input placeholder={t('Sorgu adı','Query name')} aria-label={t('Sorgu adı','Query name')} value={name} onChange={e=>label(e.target.value)}/>
    <label><input type="checkbox" disabled={!canShare} checked={team} onChange={e=>share(e.target.checked)}/>{tr?'Ekiple paylaş':'Share with team'}</label>
    <button disabled={!name.trim()} onClick={()=>save()}>{tr?'Kaydet':'Save'}</button>
    <button disabled={!saved.some(s=>s.owner===user.id&&s.name===name.trim())} onClick={()=>save(true)}>{tr?'Sil':'Delete'}</button>
    {saved.filter(s=>s.owner===user.id||s.team).map(s=><button key={JSON.stringify([s.owner,s.name])}
      onClick={()=>{set(s.query);label(s.owner===user.id?s.name:'');share(canShare&&s.team)}}>{s.name} · {s.team?t('Ekip','Team'):t('Özel','Private')}</button>)}
    <p role="status" className="result-state">
      {busy?t('… Yükleniyor','… Loading'):failed?t('⚠ Kaynak hatası · Tekrar deneyin','⚠ Source failed · Retry'):loaded?'✓ '+t('Yüklendi','Loaded'):t('Kaynak seçin','Select a source')}
      {old&&t(' · ⚠ Veri güncel olmayabilir',' · ⚠ Data may be stale')}
      {loaded>0&&(' · '+hits.length+t(' sonuç',' results')+(!hits.length&&!failed&&!busy?t(' · Eşleşme yok',' · No matches'):''))}
      {message!==t('Yüklendi','Loaded')&&message&&' · '+message}
    </p>
    {last>0&&<nav aria-label={t('Sonuç sayfaları','Result pages')}>
      <button disabled={!current} onClick={()=>go(current-1)}>{tr?'Önceki':'Previous'}</button>
      <span aria-live="polite"> {current+1} / {last+1} </span>
      <button disabled={current===last} onClick={()=>go(current+1)}>{tr?'Sonraki':'Next'}</button>
    </nav>}
    <Timeline tr={tr} events={visible.filter(r=>r.kind==='events')}/>
    {visible.filter(r=>r.kind!=='events').map(r=><details key={r.kind+(r.id??r.host_id)}>
      <summary>{r.kind} · {r.title||r.host_id||r.id}</summary><pre>{JSON.stringify(r,null,2)}</pre>
    </details>)}
  </details>
}
