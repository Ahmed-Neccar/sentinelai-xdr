import { createContext, useEffect, useRef, useState } from 'react'
import { Bell, BellRing, Activity, ArrowUpRight } from 'lucide-react'
import { api } from '../../services/http'
import { hashForDetection } from '../../app/router'
import { normalizeSeverity, SEVERITY_COLOR, SEVERITY_ORDER } from '../../design/severity'
import { translate, type Language } from '../../i18n'

type Finding = {id:string; title:string; severity:string; created_at:string; summary?:string; mitre?:unknown[]}
type Snapshot = {scope:string; items:Finding[]; unread:string[]; updated:number; failed:boolean}
const empty: Snapshot = {scope:'', items:[], unread:[], updated:0, failed:false}
const priority = (item:Finding) => ['critical','high'].includes(normalizeSeverity(item.severity))

export function useAlarmFeed(scope:string) {
  const [data, setData] = useState(empty)
  useEffect(() => {
    if (!scope) {setData(empty); return}
    let cycle:AbortController
    const seen = new Set<string>()
    let initial = true
    function poll() {
      cycle?.abort()
      cycle = new AbortController()
      const signal = AbortSignal.any([cycle.signal,AbortSignal.timeout(12000)])
      const current = cycle
      api<{items:Finding[]}>('/detections?page_size=30',{signal}).then(({items}) => {
        if (current.signal.aborted) return
        const incoming = items.filter(row => !initial && priority(row) && !seen.has(row.id)).map(row => row.id)
        initial = false
        items.filter(priority).forEach(row => seen.add(row.id))
        while (seen.size > 600) seen.delete(seen.values().next().value!)
        const updated = Date.now()
        setData(old => {
          const prior = old.scope === scope ? old.unread : []
          const unread = items.filter(row => priority(row) && (prior.includes(row.id) || incoming.includes(row.id))).map(row => row.id)
          return {scope, items, unread, updated, failed:false}
        })
      }).catch(() => {
        if (!current.signal.aborted) setData(old => ({...(old.scope === scope ? old : empty),scope,failed:true}))
      })
    }
    poll()
    const timer = window.setInterval(poll,15000)
    return () => {cycle.abort(); window.clearInterval(timer)}
  },[scope])
  return {...(scope && data.scope === scope ? data : empty),
    read:(id?:string) => setData(old => ({...old,unread:id ? old.unread.filter(x => x !== id) : []}))}
}
type Feed = ReturnType<typeof useAlarmFeed>
export const AlarmContext = createContext<Feed|null>(null)

function freshness(feed:Feed,tr:boolean) {
  const time = feed.updated ? new Date(feed.updated).toLocaleTimeString(tr?'tr-TR':'en-GB') : ''
  if (feed.failed) return (tr?'Akış kesildi':'Feed unavailable') + (time?' · '+time:'')
  return time ? (tr?'Son kontrol ':'Checked ')+time+' · 15 s' : (tr?'Bağlanıyor…':'Connecting…')
}

export function AlarmBell({feed,language}:{feed:Feed;language:Language}) {
  const tr = language==='tr'
  const [open,setOpen] = useState(false)
  const root = useRef<HTMLDivElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  useEffect(()=>{
    if (!open) return
    function outside(e:PointerEvent) {if (!root.current?.contains(e.target as Node)) setOpen(false)}
    function escape(e:KeyboardEvent) {if(e.key==='Escape'){setOpen(false); trigger.current?.focus()}}
    document.addEventListener('pointerdown',outside)
    document.addEventListener('keydown',escape)
    return ()=>{document.removeEventListener('pointerdown',outside); document.removeEventListener('keydown',escape)}
  },[open])
  const count = feed.unread.length
  const label = tr?'Alarm merkezi':'Alarm center'
  const items = feed.items.filter(priority).sort((a,b)=>Number(feed.unread.includes(b.id))-Number(feed.unread.includes(a.id)))
  return <div className="alarm-anchor" ref={root} onBlur={e=>{if(!e.currentTarget.contains(e.relatedTarget)) setOpen(false)}}>
    <button className="alarm-trigger" ref={trigger} aria-expanded={open} aria-label={label+' · '+count} title={label} onClick={()=>setOpen(!open)}>
      {count ? <BellRing size={18} key={feed.unread.join()} /> : <Bell size={18}/>}
      {!!count && <b>{count}</b>}{feed.failed && <span>!</span>}
    </button>
    <span className="alarm-sr" aria-live="polite">{count ? count+(tr?' yeni yüksek veya kritik alarm':' new high or critical alerts'):''}{feed.failed && freshness(feed,tr)}</span>
    {open && <section className="alarm-menu" aria-label={label}>
      <strong>{label}</strong><small>{freshness(feed,tr)}</small>
      <p>{tr?'Son 30 bulgu · Kritik ve yüksek':'Latest 30 findings · Critical and high'}</p>
      {!!count && <button className="secondary" onClick={()=>feed.read()}>{tr?'Tümünü okundu işaretle':'Mark all as read'}</button>}
      {!items.length && !!feed.updated && <p>{tr?'Bu örnekte öncelikli alarm yok.':'No priority alerts in this sample.'}</p>}
      {items.map(row=><button className="alarm-row" key={row.id} onClick={()=>{feed.read(row.id);setOpen(false);window.location.hash=hashForDetection(row.id)}}>
        <small>{feed.unread.includes(row.id) && '● '}{translate(normalizeSeverity(row.severity),language)} · {new Date(row.created_at).toLocaleString(tr?'tr-TR':'en-GB')}</small>
        {row.title}
      </button>)}
    </section>}
  </div>
}

export function AlarmStrip({feed,language,inspect}:{feed:Feed;language:Language;inspect:(item:Finding)=>void}) {
  const tr=language==='tr'
  const focus = [...feed.items].filter(priority).sort((a,b)=>
    Number(feed.unread.includes(b.id))-Number(feed.unread.includes(a.id)) ||
    SEVERITY_ORDER.indexOf(normalizeSeverity(a.severity))-SEVERITY_ORDER.indexOf(normalizeSeverity(b.severity)))[0]
  const fresh = focus && feed.unread.includes(focus.id)
  return <section className={'alarm-strip'+(fresh?' incoming':'')} aria-label={tr?'Alarm özeti':'Alert overview'}>
    <div className="alarm-distribution">
      <strong><Activity size={17}/>{tr?'Alarm dağılımı':'Alert distribution'}</strong>
      <small className={feed.failed?'interrupted':''}>{freshness(feed,tr)}</small>
      <div className="alarm-track" aria-hidden="true">{SEVERITY_ORDER.map(level=>
        <i key={level} style={{background:SEVERITY_COLOR[level],flexGrow:feed.items.filter(x=>normalizeSeverity(x.severity)===level).length}}/>)}</div>
      <div className="alarm-legend">{!!feed.updated && SEVERITY_ORDER.map(level=>
        <span key={level}><i style={{background:SEVERITY_COLOR[level]}}/>{translate(level,language)} <b>{feed.items.filter(x=>normalizeSeverity(x.severity)===level).length}</b></span>)}</div>
    </div>
    <div className="alarm-focus">
      <small>{tr?'Son 30 bulgu · Öncelikli alarm':'Latest 30 findings · Priority alert'}</small>
      {focus ? <button key={focus.id} onClick={()=>{feed.read(focus.id);inspect(focus)}}>
        <BellRing size={19}/><span>{fresh && (tr?'YENİ · ':'NEW · ')}{translate(normalizeSeverity(focus.severity),language)} · {focus.title}</span><ArrowUpRight size={18}/>
      </button> : <p>{!feed.updated?'—':tr?'Kritik veya yüksek alarm yok.':'No critical or high alerts.'}</p>}
    </div>
  </section>
}
