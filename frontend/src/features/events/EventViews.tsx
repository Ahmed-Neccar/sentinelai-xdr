import {ServerSearches} from './ServerSearches'
import { useState } from 'react'
import { translate, type Language } from '../../i18n'
import type { EventWindow } from './eventPath'
import './eventViews.css'

export type View = {
  host: string
  range: EventWindow
  query: string
  severity: string
  type: string
  source: string
  hidden: string[]
}
type Saved = View & { name: string }

export function histogram(times: number[], range: EventWindow, now: number) {
  const valid = times.filter(Number.isFinite)
  const end = range === 'all' && valid.length ? Math.max(...valid) : now
  const start = range === 'all' ? Math.min(end - 1, ...valid) : end - { '1h': 1, '24h': 24, '7d': 168 }[range] * 3600000
  const step = (end - start) / 12
  const counts = Array<number>(12).fill(0)
  for (const time of valid) {
    if (time >= start && time <= end) counts[Math.min(11, Math.floor((time - start) / step))]++
  }
  return { counts, start, end, step }
}

function read(key: string, columns: string[]): Saved[] {
  try {
    const rows = JSON.parse(localStorage.getItem(key) || '[]')
    if (!Array.isArray(rows)) return []
    return rows.filter(v => v && ['name','host','type','severity','source','query'].every(k => typeof v[k] === 'string')
      && ['all','1h','24h','7d'].includes(v.range) && Array.isArray(v.hidden)
      && v.hidden.every((c: unknown) => typeof c === 'string' && columns.includes(c))
      && new Set(v.hidden).size === v.hidden.length && columns.some(c => !v.hidden.includes(c))).slice(0, 30)
  } catch { return [] }
}

type ChartState = 'pending' | 'loading' | 'error' | 'ready' | 'refreshing' | 'stale'

export default function EventViews({ language, storageKey, columns, view, apply, times, total, now, chartState = 'ready' }: {
  language: Language; storageKey: string; columns: string[]; view: View
  apply: (view: View) => void; times: number[]; total: number; now: number; chartState?: ChartState
}) {
  const label = (en: string, tr: string) => language === 'tr' ? tr : en
  const [saved, setSaved] = useState(() => read(storageKey, columns))
  const [device, setDevice] = useState('')
  const [name, setName] = useState('')
  const [message, setMessage] = useState('')
  const store = (next: Saved[], feedback: string) => {
    try {
      localStorage.setItem(storageKey, JSON.stringify(next))
      setSaved(next)
      setMessage(feedback)
      setName('')
    } catch { setMessage(label('Browser storage unavailable.', 'Tarayıcı depolama alanına erişilemiyor.')) }
  }
  const chartVisible = chartState === 'ready' || chartState === 'refreshing' || chartState === 'stale'
  const { counts, start, end, step } = histogram(chartVisible ? times : [], view.range, now)
  const peak = Math.max(1, ...counts)
  const stamp = (ms: number) => new Date(ms).toLocaleString(language, { timeZoneName:'short', month:'short', day:'numeric', hour:'2-digit', minute:'2-digit' })
  return <section className="event-views" aria-label={label('Event analysis','Olay analizi')}>
    <div className="ev-actions">
      <form onSubmit={e=>{
        e.preventDefault()
        if (!device.trim()) return
        apply({...view,host:device.trim()})
        setDevice('')
        setMessage('')
      }}>
        <input aria-label={label('Exact device ID','Tam cihaz kimliği')} placeholder={label('Exact device ID','Tam cihaz kimliği')}
          value={device} onChange={e=>setDevice(e.target.value)}/>
        <button className="secondary" disabled={!device.trim()}>{label('Find device','Cihazı bul')}</button>
      </form>
      <details>
        <summary>{label('Columns','Sütunlar')} · {columns.length - view.hidden.length}</summary>
        {columns.map(c => <label key={c}>
          <input type="checkbox" checked={!view.hidden.includes(c)}
            disabled={!view.hidden.includes(c) && view.hidden.length === columns.length - 1}
            onChange={e => apply({ ...view, hidden: e.target.checked ? view.hidden.filter(x => x !== c) : [...view.hidden,c] })}/>
          {translate(c,language)}
        </label>)}
      </details>
      <form onSubmit={e => {
        e.preventDefault()
        if (!name.trim()) return
        if (saved.some(v => v.name === name.trim())) return setMessage(label('Choose a different name.', 'Başka bir ad seçin.'))
        store([...saved, { ...view, name:name.trim() }], label('Saved in this browser.', 'Bu tarayıcıya kaydedildi.'))
      }}>
        <input aria-label={label('View name','Görünüm adı')} placeholder={label('View name','Görünüm adı')} maxLength={60} value={name} onChange={e=>setName(e.target.value)}/>
        <button className="secondary" disabled={!name.trim() || saved.length >= 30}>{label('Save view','Görünümü kaydet')}</button>
      </form>
      <button className="secondary" type="button" onClick={()=>{apply({range:'all',host:'',type:'',query:'',severity:'',source:'',hidden:[]});setMessage('')}}>{label('Reset filters and columns','Filtreleri ve sütunları sıfırla')}</button>
    </div>
    <small>{label('Views store filters and columns in this browser only.','Görünümler filtreleri ve sütunları yalnızca bu tarayıcıda saklar.')}</small>
    <div className="ev-actions">{saved.map(v => <span key={v.name}>
      <button type="button" className="secondary" onClick={()=>{apply(v);setMessage(label('Applied','Uygulandı')+' · '+v.name)}}>{v.name}</button>
      <button type="button" className="secondary" aria-label={label('Delete','Sil')+' '+v.name} onClick={()=>store(saved.filter(x=>x.name!==v.name),label('Deleted','Silindi'))}>×</button>
    </span>)}</div>
    <div role="status">{message}</div>
    <ServerSearches view={view} tr={language==='tr'}/>
    <strong>{label('Events over time','Zamana göre olaylar')}{chartVisible && <> · {times.length} / {total}</>}</strong>
    {chartState === 'pending' && <p role="status">{label('Filter changed. Refresh or resume to apply it.','Filtre değişti. Uygulamak için yenileyin veya akışı sürdürün.')}</p>}
    {chartState === 'loading' && <p role="status">{label('Loading chart…','Grafik yükleniyor…')}</p>}
    {chartState === 'error' && <p role="alert">{label('Chart data unavailable. Refresh to try again.','Grafik verisi alınamadı. Tekrar yenileyin.')}</p>}
    {chartState === 'refreshing' && <p role="status">{label('Refreshing chart · last confirmed data','Grafik yenileniyor · son doğrulanan veri')}</p>}
    {chartState === 'stale' && <p role="status">{label('Last confirmed chart · refresh failed','Son doğrulanan grafik · yenileme başarısız')}</p>}
    <p>{label('Chart and source filter cover the latest 100 matches. Search checks device and event type.', 'Grafik ve kaynak filtresi son 100 eşleşmeyi kapsar. Arama, cihaz ve olay türünü tarar.')}</p>
    {chartVisible && times.length>0 && <figure>
      <ol>{counts.map((n,i)=>{
        const description = stamp(start+i*step)+' – '+stamp(start+(i+1)*step)+' · '+n
        return <li key={i} title={description} aria-label={description}><span>{n}</span><i className="event-column" style={{height:44,transformOrigin:"bottom",transform:`scaleY(${Math.max(1/44,n/peak)})`,opacity:n?1:0.2}}/></li>
      })}</ol>
      <figcaption><span>{stamp(start)}</span><span>{stamp(end)}</span></figcaption>
    </figure>}
  </section>
}
