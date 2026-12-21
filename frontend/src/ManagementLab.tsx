import {useState} from 'react'

type Props = {tr:boolean}

function Fleet({tr}:Props){
  const [rows,setRows]=useState(['LAB-A','LAB-B','LAB-C'].map((name,i)=>({
    name,online:i!==2,version:i===0?'1.0':'—',policy:'—',selected:false
  })))
  const [policy,setPolicy]=useState('Audit')
  const [report,setReport]=useState('')
  const selected=rows.filter(r=>r.selected)
  function apply(update:boolean){
    const ready=selected.filter(r=>r.online && (update?r.version==='1.0':r.version==='—'))
    setRows(rows.map(r=>ready.includes(r)?{...r,version:update?'1.1':'1.0',policy}:r))
    setReport((tr?'Uygulandı ':'Applied ')+ready.length+(tr?' · Atlandı ':' · Skipped ')+(selected.length-ready.length))
  }
  return <>
    {rows.map(row=><p key={row.name}><label>
      <input type="checkbox" checked={row.selected} onChange={()=>{
        setReport('')
        setRows(rows.map(r=>r===row?{...r,selected:!r.selected}:r))
      }}/> {row.name} · {row.online?(tr?'Bağlı':'Online'):(tr?'Çevrimdışı':'Offline')} · {row.version} · {row.policy}
    </label></p>)}
    <p>{tr?'Dağıtım için bağlı ve boş hedef, güncelleme için bağlı v1.0 gerekir.':'Deploy to online empty targets. Update online v1.0 agents.'}</p>
    <label>{tr?'Politika':'Policy'} <select value={policy} onChange={e=>{setPolicy(e.target.value);setReport('')}}>
      <option>Audit</option><option>Metadata only</option>
    </select></label>
    <button className="secondary" disabled={!selected.length} onClick={()=>apply(false)}>{tr?'Toplu dağıt':'Deploy batch'}</button>
    <button className="secondary" disabled={!selected.length} onClick={()=>apply(true)}>{tr?'Güncelle':'Update'} 1.1</button>
    <output>{report}</output>
  </>
}

const catalog=[
  ['AWS CloudTrail','cloudtrail:LookupEvents'],
  ['Microsoft Entra','AuditLog.Read.All'],
  ['Azure Activity','Microsoft.Insights/eventtypes/values/read']
]
function Catalog({tr}:Props){
  const [source,setSource]=useState(0)
  const [permission,setPermission]=useState(false)
  const [online,setOnline]=useState(true)
  const [tested,setTested]=useState(false)
  const scope=catalog[source][1]
  return <>
    <select aria-label={tr?'Kaynak':'Source'} value={source} onChange={e=>{
      setSource(Number(e.target.value));setPermission(false);setOnline(true);setTested(false)
    }}>{catalog.map(([name],i)=><option key={name} value={i}>{name}</option>)}</select>
    <p>{tr?'Olayları okumak için gereken yetki':'Required to read events'} · {scope}</p>
    <label><input type="checkbox" checked={permission} onChange={()=>{setPermission(!permission);setTested(false)}}/>{tr?'Okuma izni var':'Read granted'}</label>
    <label><input type="checkbox" checked={online} onChange={()=>{setOnline(!online);setTested(false)}}/>{tr?'Kaynak erişilebilir':'Reachable'}</label>
    <button className="secondary" onClick={()=>setTested(true)}>{tr?'Bağlantıyı sına':'Test connection'}</button>
    <output>{tested && (!online?(tr?'Zaman aşımı · Kaynak adresini kontrol edin':'Timeout · Check source address'):
      !permission?(tr?'403 · Okuma iznini kontrol edin ':'403 · Check read permission ')+scope:
      (tr?'Başarılı · Örnek kayıt okundu':'Success · Sample read'))}</output>
  </>
}

const samples=[
  {technique:'T1059.001',event:'PowerShell',counts:[1,3,5]},
  {technique:'T1110',event:'Failed login',counts:[2,7,9]}
]
function Editor({tr}:Props){
  const [versions,setVersions]=useState([{source:0,threshold:3}])
  const [draft,setDraft]=useState(versions[0])
  const [hits,setHits]=useState<number>()
  const current=versions[versions.length-1]
  const sample=samples[draft.source]
  const valid=Number.isInteger(draft.threshold)&&draft.threshold>=1&&draft.threshold<=100
  function edit(next:typeof draft){setDraft(next);setHits(undefined)}
  return <>
    <p>v{versions.length} · {samples[current.source].event} ≥ {current.threshold}</p>
    <select aria-label={tr?'Olay':'Event'} value={draft.source} onChange={e=>edit({...draft,source:Number(e.target.value)})}>
      {samples.map((s,i)=><option key={s.event} value={i}>{s.event}</option>)}
    </select>
    <label>{tr?'Dakikadaki en az olay':'Minimum events per minute'}
      <input type="number" min={1} max={100} value={draft.threshold||''} onChange={e=>edit({...draft,threshold:Number(e.target.value)})}/>
    </label>
    <p>MITRE ATT&amp;CK · {sample.technique} · {tr?'Örnek dakikalar':'Sample minutes'} [{sample.counts.join(', ')}]</p>
    <button className="secondary" disabled={!valid} onClick={()=>setHits(sample.counts.filter(n=>n>=draft.threshold).length)}>{tr?'Sına':'Simulate'}</button>
    <output>{hits!==undefined && (tr?'Eşleşme ':'Matches ')+hits+'/'+sample.counts.length}</output>
    <button className="secondary" disabled={!valid||hits===undefined||draft===current} onClick={()=>setVersions([...versions,draft])}>{tr?'Sürümü kaydet':'Save version'}</button>
    {versions.slice(0,-1).map((v,i)=><button className="secondary" key={i} onClick={()=>{edit(v);setVersions([...versions,v])}}>
      {tr?'Geri yükle':'Restore'} v{i+1} · {samples[v.source].event} ≥ {v.threshold}
    </button>)}
  </>
}

export function ManagementLab({section,tr}:Props & {section:string}){
  const panel=section==='Cases'?<ResponseLab tr={tr}/>:section==='Ingestion'?<HealthLab tr={tr}/>:section==='Settings'?<UpdateLab tr={tr}/>:section==='Sensors'?<Fleet tr={tr}/>:section==='Cloud connectors'?<Catalog tr={tr}/>:section==='Rules'?<Editor tr={tr}/>:null
  if(!panel)return null
  return <div hidden={!panel} className="content">
    <details key={section} className="panel preferences" style={{overflowWrap:'anywhere'}}>
      <summary>{tr?'Yerel simülasyon':'Local simulation'} · {section==='Cases'?(tr?'Müdahale onayı':'Response approval'):section==='Ingestion'?(tr?'Sistem sağlığı':'System health'):section==='Settings'?(tr?'Güncelleme merkezi':'Update center'):section==='Sensors'?(tr?'Ajan yönetimi':'Agent management'):
        section==='Rules'?(tr?'Kural editörü':'Rule editor'):(tr?'Entegrasyon kataloğu':'Integration catalog')}</summary>
      <p>{tr?'Sentetik veri. Sayfa değişince sıfırlanır.':'Synthetic data. Resets on navigation.'}</p>
      <div style={{display:'flex',flexWrap:'wrap',alignItems:'center',gap:12}}>{panel}</div>
    </details>
  </div>
}

function ResponseLab({tr}:Props){
  const [state,setState]=useState('pending')
  const [minutes,setMinutes]=useState('15')
  const pending=state==='pending'
  const active=state==='active'
  return <>
    <strong>{tr?'İzolasyon · Tek cihaz':'Isolation · One device'} · LAB-A</strong>
    <label>{tr?'Süre (dk)':'Duration (min)'} <select disabled={!pending} value={minutes} onChange={e=>setMinutes(e.target.value)}>
      <option>15</option><option>30</option><option>60</option>
    </select></label>
    <output>{tr?({pending:'Onay bekliyor',active:'Onaylandı',cancelled:'İptal edildi',reverted:'Geri alındı'}[state]):state} · LAB-A · {minutes} min</output>
    {pending?<><button className="secondary" onClick={()=>setState('active')}>{tr?'İzolasyonu onayla':'Approve isolation'}</button>
      <button className="secondary" onClick={()=>setState('cancelled')}>{tr?'İptal':'Cancel'}</button></>:
      <button className="secondary" onClick={()=>setState(active?'reverted':'pending')}>{active?(tr?'Geri al':'Undo'):(tr?'Yeni talep':'New request')}</button>}
  </>
}

function HealthLab({tr}:Props){
  const [sample,setSample]=useState('incident')
  const [queue,lag,failed]=sample==='incident'?[152,95,4]:sample==='boundary'?[100,60,0]:[2,3,0]
  const metrics=[
    {name:tr?'Kuyruk':'Backlog',value:queue,limit:100},
    {name:tr?'Veri gecikmesi (sn)':'Data lag (s)',value:lag,limit:60},
    {name:tr?'Teslim hataları':'Delivery failures',value:failed,limit:0}
  ]
  return <>
    <label>{tr?'Örnek':'Sample'} <select value={sample} onChange={e=>setSample(e.target.value)}>
      <option value="incident">{tr?'Kesinti':'Incident'}</option>
      <option value="boundary">{tr?'Eşik':'Boundary'}</option>
      <option value="normal">{tr?'Normal':'Normal'}</option>
    </select></label>
    <div role="status">
      <strong>{metrics.some(m=>m.value>m.limit)?(tr?'Sistem uyarısı':'System warning'):(tr?'Sağlıklı':'Healthy')}</strong>
      {metrics.map(m=><p key={m.name}>{m.name} · {m.value} / {m.limit} {m.value>m.limit?(tr?'Eşik aşıldı':'Above limit'):'OK'}</p>)}
    </div>
  </>
}

function UpdateLab({tr}:Props){
  const [version,setVersion]=useState('1.0')
  const [backup,setBackup]=useState('')
  const [confirm,setConfirm]=useState(false)
  const [restored,setRestored]=useState(false)
  return <>
    <output>{tr?'Kurulu':'Installed'} v{version} · {tr?'Yedek':'Backup'} {backup||'—'} {restored&&(tr?'Geri yüklendi':'Restored')}</output>
    <button className="secondary" disabled={!!backup} onClick={()=>setBackup(version)}>{tr?'Yedekle':'Back up'}</button>
    <button className="secondary" disabled={!backup||version==='1.1'} onClick={()=>{setVersion('1.1');setRestored(false)}}>{tr?'Güncelle':'Update'} v1.1</button>
    {confirm?<><button className="secondary" onClick={()=>{setVersion(backup);setConfirm(false);setRestored(true)}}>{tr?'Geri yüklemeyi onayla':'Confirm restore'} v{backup}</button>
      <button className="secondary" onClick={()=>setConfirm(false)}>{tr?'İptal':'Cancel'}</button></>:
      <button className="secondary" disabled={!backup||backup===version} onClick={()=>setConfirm(true)}>{tr?'Geri yükle':'Restore'}</button>}
  </>
}
