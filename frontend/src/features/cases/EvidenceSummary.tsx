import { useState } from 'react'
import type { Language } from '../../i18n'
import './evidenceSummary.css'

type EventRow = { id: string; event_time?: string; event_type?: string; host_id?: string | null }
type Finding = { id: string; title: string; events?: EventRow[] }
type Entry = { event: EventRow; time: number; sources: Set<string> }

export function buildTimeline(findings: Finding[]) {
  const unique = new Map<string, Entry>()
  for (const finding of findings) {
    for (const event of finding.events ?? []) {
      if (!event.id || !finding.id) continue
      const existing = unique.get(event.id)
      if (existing) {
        existing.sources.add(finding.id)
        continue
      }
      const time = Date.parse(event.event_time ?? '')
      unique.set(event.id, { event, time: Number.isFinite(time) ? time : Infinity, sources: new Set([finding.id]) })
    }
  }
  return [...unique.values()].sort((a,b) => a.time-b.time || a.event.id.localeCompare(b.event.id))
}

function goToSource(button: HTMLElement, id: string) {
  const dialog = button.closest('[role="dialog"]')
  const target = document.getElementById(id)
  if (dialog && target?.closest('[role="dialog"]') === dialog) target.focus()
}

export function EvidenceSummary({ findings = [], language }: { findings?: Finding[]; language: Language }) {
  const tr = language === 'tr'
  const [host, setHost] = useState('')
  const [type, setType] = useState('')
  const timeline = buildTimeline(findings)
  const missing = findings.filter(f=>!f.id || !f.events?.some(e=>e.id)).length
  const options = (field: 'event_type'|'host_id') => [...new Set(timeline.flatMap(({event})=>{
    const value = event[field]
    return value?.trim() ? [value] : []
  }))]
  const hosts = options('host_id')
  const types = options('event_type')
  const activeHost = hosts.includes(host) ? host : ''
  const activeType = types.includes(type) ? type : ''
  const matches = timeline.filter(({event})=>(!activeHost || event.host_id===activeHost) && (!activeType || event.event_type===activeType))
  const labels = new Map(findings.map((f,i)=>[f.id,i+1]))
  const unknown = timeline.filter(row=>!Number.isFinite(row.time)).length
  const suggestions = new Map<string, { device:string; kind:string; count:number }>()
  for (const {event} of timeline) {
    const device = event.host_id
    const kind = event.event_type
    if (!device?.trim() || !kind?.trim()) continue
    const key = JSON.stringify([device,kind])
    const pair = suggestions.get(key) ?? { device, kind, count:0 }
    pair.count++
    suggestions.set(key,pair)
  }
  const top = [...suggestions.values()].sort((a,b)=>b.count-a.count).slice(0,3)
  const stamp = (time:number) => new Date(time).toLocaleString(tr?'tr-TR':'en-GB',{timeZone:'UTC',hour12:false})
  return <section className="case-section case-evidence">
    <h3>{tr?'Kanıt özeti':'Evidence summary'}</h3>
    <p>{tr?'Bağlı bulgular':'Linked findings'} · {findings.length} / {tr?'Benzersiz olaylar':'Unique events'} · {timeline.length}</p>
    {!timeline.length ? <p role="status">{tr?'Olay özeti için yeterli kanıt yok.':'Insufficient evidence for an event summary.'}</p> :
      <>
        <p>{tr?'Cihaz':'Devices'} · {hosts.length} / {tr?'Olay türü':'Event types'} · {types.length}</p>
        {missing>0 && <p role="status">{tr?'Bağlı olayı eksik bulgular':'Findings without linked events'} · {missing}</p>}
        {unknown>0 && <p role="status">{tr?'Zamanı bilinmeyen olaylar en sonda':'Events with unknown times appear last'} · {unknown}</p>}
        <h4>{tr?'Önerilen sorgular':'Suggested queries'}</h4>
        <p>{tr?'Yalnızca bu vakadaki olayları filtreler.':'Filters events in this case only.'}</p>
        {top.map(({device,kind,count})=><button key={JSON.stringify([device,kind])} type="button" className="secondary"
          aria-pressed={activeHost===device && activeType===kind}
          onClick={()=>{setHost(device);setType(kind)}}>
          <bdi>{device}</bdi> · <bdi>{kind}</bdi> ({count})
        </button>)}
        <div className="case-evidence-filters">
          <label>{tr?'Cihaz':'Device'}
            <select value={activeHost} onChange={e=>setHost(e.target.value)}>
              <option value="">{tr?'Tüm cihazlar':'All devices'}</option>
              {hosts.map(h=><option key={h} value={h}>{h}</option>)}
            </select>
          </label>
          <label>{tr?'Olay türü':'Event type'}
            <select value={activeType} onChange={e=>setType(e.target.value)}>
              <option value="">{tr?'Tüm türler':'All types'}</option>
              {types.map(t=><option key={t} value={t}>{t}</option>)}
            </select>
          </label>
          <button className="secondary" type="button" onClick={()=>{setHost('');setType('')}}>{tr?'Temizle':'Clear'}</button>
        </div>
        <h4>{tr?'Olay zaman çizelgesi':'Event timeline'} · UTC</h4>
        <p role="status">{matches.length ? (tr?'Eşleşen olaylar':'Matching events')+' · '+matches.length :
          (tr?'Bu ölçütlerle eşleşen olay yok.':'No events match these filters.')}</p>
        <ol className="case-evidence-list">{matches.map(({event,time,sources})=><li key={event.id}>
          {Number.isFinite(time)?<time dateTime={event.event_time}>{stamp(time)}</time>:<span>{tr?'Zaman bilinmiyor':'Unknown time'}</span>}
          <div><bdi>{event.event_type || (tr?'Tür bilinmiyor':'Unknown type')}</bdi> · <bdi>{event.host_id || '—'}</bdi></div>
          {[...sources].map(id=><button type="button" className="secondary" key={id}
            aria-label={(tr?'Kaynak':'Source')+' '+labels.get(id)+' · '+event.id}
            onClick={e=>goToSource(e.currentTarget,'case-event-'+id+'-'+event.id)}>
            {tr?'Kaynak':'Source'} {labels.get(id)} · {event.id.slice(0,8)}
          </button>)}
        </li>)}</ol>
      </>}
    {findings.length>0 && <details>
      <summary>{tr?'Kaynaklara git':'Go to sources'}</summary>
      <ol>{findings.map(f=><li key={f.id}>
        <button type="button" className="secondary" onClick={e=>goToSource(e.currentTarget,'case-finding-'+f.id)}>
          {f.title} · {f.id.slice(0,8)}
        </button>
      </li>)}</ol>
    </details>}
  </section>
}
