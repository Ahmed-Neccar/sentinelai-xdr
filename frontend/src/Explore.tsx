import {useState,useMemo,useEffect} from 'react'

type Row = Record<string,any>
type User = {id:string;organization_id:string;roles:string[]}
type Query = {text:string;host:string;severity:string;kind:string}
type Saved = {owner:string;name:string;team:boolean;query:Query}
const empty = {text:'',host:'',severity:'',kind:''}
const sources = ['events','hosts','cases','detections']
const account = (r:Row)=>String(r.user_name || r.username || r.attributes?.user_name || r.attributes?.username || r.attributes?.user || '—')

export function Timeline({events}:{events:Row[]}) {
  const [selected,select] = useState<string>()
  const rows = [...events].sort((a,b)=>Date.parse(a.event_time)-Date.parse(b.event_time))
  const active = rows.find(r=>String(r.id)===selected)
  if(!rows.length)return null
  return <section style={{overflowWrap:'anywhere'}}>
    <h3>Olay zaman çizelgesi</h3>
    <ol>{rows.map(r=><li key={r.id}><button type="button" aria-pressed={active===r}
      onClick={()=>select(active===r?undefined:String(r.id))}>{r.event_time} · {r.event_type} · {r.host_id}</button></li>)}</ol>
    {active&&<pre style={{whiteSpace:'pre-wrap'}}>{JSON.stringify(active,null,2)}</pre>}
    <details><summary>İlişkiler</summary>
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
        <table><caption>Cihaz, kullanıcı ve olay ilişkileri</caption>
          <thead><tr>{['Cihaz','Kullanıcı','Olay','Kimlik'].map(h=><th scope="col" key={h}>{h}</th>)}</tr></thead>
          <tbody>{rows.map(r=><tr key={r.id}><td>{r.host_id??'—'}</td><td>{account(r)}</td><td>{r.event_type}</td><td>{r.id}</td></tr>)}</tbody>
        </table>
      </div>
    </details>
  </section>
}

export function Explore({user,load}:{user:User;load:(url:string)=>Promise<any>}) {
  const key='explore.v1.'+user.organization_id
  const canShare=user.roles.some(role=>['administrator','analyst'].includes(role))
  const [q,set]=useState(empty)
  const [name,label]=useState('')
  const [team,share]=useState(false)
  const [message,status]=useState('')
  const [rows,update]=useState<Row[]>([])
  const [busy,wait]=useState(false)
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
      status(remove?'Silindi':'Kaydedildi')
    }catch{status('Yerel kayıt başarısız')}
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
  async function search(){
    status('')
    wait(true)
    const results=await Promise.allSettled(sources.map(async kind=>{
      const data=await load('/'+kind+'?page_size=100')
      return (Array.isArray(data)?data:data.items).map((row:Row)=>({...row,kind}))
    }))
    fail(results.some(r=>r.status==='rejected'))
    if(results.some(r=>r.status==='fulfilled')){
      update(results.flatMap(r=>r.status==='fulfilled'?r.value:[]))
      stamp(Date.now())
      expire(false)
    }else if(rows.length)expire(true)
    status(results.every(r=>r.status==='fulfilled')?'Yüklendi':'')
    wait(false)
  }
  const index=useMemo(()=>rows.map(r=>JSON.stringify(r).toLowerCase()),[rows])
  const term=q.text.trim().toLowerCase()
  const hits=useMemo(()=>rows.filter((r,i)=>(!q.kind||q.kind===r.kind)&&(!q.host||q.host===r.host_id)&&
    (!q.severity||q.severity===r.severity)&&index[i].includes(term)),[rows,index,q,term])
  const last=Math.max(0,Math.ceil(hits.length/25)-1)
  const current=Math.min(page,last)
  const visible=hits.slice(current*25,current*25+25)
  return <details className="explore" style={{maxWidth:'100%',overflow:'auto'}}>
    <summary>Global arama</summary>
    <p>Her kaynağın ilk sayfasında ara. Paylaşım bu tarayıcıda kuruluş içi simülasyondur.</p>
    <button disabled={busy} onClick={search}>{busy?'Yükleniyor':'Kaynakları yükle'}</button>
    <input placeholder="Ara" aria-label="Ara" value={q.text} onChange={e=>set({...q,text:e.target.value})}/>
    {(['kind','host','severity'] as const).map((field,i)=><select key={field} aria-label={field}
      value={q[field]} onChange={e=>set({...q,[field]:e.target.value})}>
      <option value="">{['Kaynak','Cihaz','Önem'][i]}</option>
      {[...new Set([q[field],...(field==='kind'?sources:rows.map(r=>r[field==='host'?'host_id':field]))])].filter(Boolean).map(v=><option key={v}>{v}</option>)}
    </select>)}
    <input placeholder="Sorgu adı" aria-label="Sorgu adı" value={name} onChange={e=>label(e.target.value)}/>
    <label><input type="checkbox" disabled={!canShare} checked={team} onChange={e=>share(e.target.checked)}/>Ekiple paylaş</label>
    <button disabled={!name.trim()} onClick={()=>save()}>Kaydet</button>
    <button disabled={!saved.some(s=>s.owner===user.id&&s.name===name.trim())} onClick={()=>save(true)}>Sil</button>
    {saved.filter(s=>s.owner===user.id||s.team).map(s=><button key={JSON.stringify([s.owner,s.name])}
      onClick={()=>{set(s.query);label(s.owner===user.id?s.name:'');share(canShare&&s.team)}}>{s.name} · {s.team?'Ekip':'Özel'}</button>)}
    <p role="status" className="result-state">
      {busy?'… Yükleniyor':failed?'⚠ Kaynak hatası · Tekrar deneyin':loaded?'✓ '+message:'Kaynak seçin'}
      {old&&' · ⚠ Veri güncel olmayabilir'}
      {loaded>0&&(' · '+hits.length+' sonuç'+(!hits.length&&!failed&&!busy?' · Eşleşme yok':''))}
      {message!=='Yüklendi'&&message}
    </p>
    {last>0&&<nav aria-label="Sonuç sayfaları">
      <button disabled={!current} onClick={()=>go(current-1)}>Önceki</button>
      <span aria-live="polite"> {current+1} / {last+1} </span>
      <button disabled={current===last} onClick={()=>go(current+1)}>Sonraki</button>
    </nav>}
    <Timeline events={visible.filter(r=>r.kind==='events')}/>
    {visible.filter(r=>r.kind!=='events').map(r=><details key={r.kind+(r.id??r.host_id)}>
      <summary>{r.kind} · {r.title||r.host_id||r.id}</summary><pre>{JSON.stringify(r,null,2)}</pre>
    </details>)}
  </details>
}
