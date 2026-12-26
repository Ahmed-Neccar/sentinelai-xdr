import {localDate} from '../../format'
import { useState } from 'react'
import type { Language } from '../../i18n'
import type { EvidenceEvent } from '../../services/detections'

export function chronological(events: EvidenceEvent[]) {
  const time = (s: string) => Number.isFinite(Date.parse(s)) ? Date.parse(s) : Infinity
  return [...events].sort((a,b) => time(a.event_time)-time(b.event_time) || a.id.localeCompare(b.id))
}

export function Assets({ events, language }: { events: EvidenceEvent[]; language: Language }) {
  const tr = language === 'tr'
  const [selected, setSelected] = useState('')
  const [limit,setLimit]=useState(25)
  const assets = new Map<string, { name:string; kind:string; events:EvidenceEvent[] }>()
  for (const event of events) {
    const entries = [[tr?'Cihaz':'Device',event.host_id], ['IP',event.src_ip], ['IP',event.dst_ip],
      [tr?'Hesap':'Account',event.attributes?.username]]
    for (const [kind, name] of entries) {
      if (typeof name !== 'string' || !name.trim()) continue
      const key = JSON.stringify([kind,name])
      if (!assets.has(key)) assets.set(key,{name,kind,events:[]})
      const group = assets.get(key)!
      if (group.events[group.events.length - 1] !== event) group.events.push(event)
    }
  }
  if (!assets.size) return <p role="status">{tr?'Bağlı olaylarda varlık bulunamadı.':'No assets in linked events.'}</p>
  const active = assets.get(selected)
  const stamp = (s:string) => Number.isFinite(Date.parse(s)) ? localDate(s, language) : '—'
  return <div style={{overflowWrap:'anywhere',padding:12}}>
    <label>{tr?'Varlık seç':'Select asset'}
      <select style={{maxWidth:'100%'}} value={active ? selected : ''} onChange={e=>{setLimit(25);setSelected(e.target.value)}}>
        <option value="">{tr?'Tüm varlıklar':'All assets'} ({assets.size})</option>
        {[...assets].map(([key,a])=><option key={key} value={key}>{a.kind} · {a.name} ({a.events.length})</option>)}
      </select>
    </label>
    {!active ? [...assets].slice(0,limit).map(([key,a])=><article key={key}>
      <h3>{a.kind} · {a.name}</h3>
      <p>{a.events.length} {tr?'bağlı olay':'linked events'} · {stamp(a.events[0].event_time)} – {stamp(a.events[a.events.length-1].event_time)}</p>
    </article>) : <ol>{active.events.slice(0,limit).map(e=><li key={e.id}><time dateTime={e.event_time}>{stamp(e.event_time)}</time> · {e.event_type}</li>)}</ol>}
    {(active?.events.length??assets.size)>limit && <button type="button" onClick={()=>setLimit(limit+25)}>{tr?'Daha fazla göster':'Show more'} · {limit} / {active?.events.length??assets.size}</button>}
  </div>
}
