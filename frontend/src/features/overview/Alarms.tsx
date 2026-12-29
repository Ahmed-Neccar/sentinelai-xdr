import { createContext, useEffect, useRef, useState } from 'react'
import { useAlarmSound } from "./useAlarmSound"
import { Volume2, VolumeX, Play, Bell, BellRing, Activity, ArrowUpRight } from 'lucide-react'
import { api } from '../../services/http'
import { hashForDetection } from '../../app/router'
import { normalizeSeverity, SEVERITY_COLOR, SEVERITY_ORDER } from '../../design/severity'
import { translate, type Language } from '../../i18n'

type Finding = {id:string; title:string; severity:string; created_at:string; summary?:string|null; mitre?:unknown[]|null}
type Snapshot = {scope:string; items:Finding[]; unread:string[]; updated:number; failed:boolean}
const empty: Snapshot = {scope:'', items:[], unread:[], updated:0, failed:false}
const priority = (item:Finding) => ['critical','high'].includes(normalizeSeverity(item.severity))

const record = (value:unknown): value is Record<string,unknown> => !!value && typeof value==='object' && !Array.isArray(value)
function isFinding(row:unknown): row is Finding {
  if (!record(row) || typeof row.id!=='string' || !row.id.trim() || typeof row.title!=='string' ||
      typeof row.severity!=='string' || !(SEVERITY_ORDER as string[]).includes(row.severity.toLowerCase()) ||
      typeof row.created_at!=='string' || !Number.isFinite(Date.parse(row.created_at))) return false
  if (row.summary!=null && typeof row.summary!=='string') return false
  if (row.mitre!=null && (!Array.isArray(row.mitre) || !row.mitre.every(item =>
    typeof item==='string' || (record(item) && ['tactic','technique','technique_id','id','name','justification'].every(
      key => item[key]==null || typeof item[key]==='string'
    ))))) return false
  return true
}
function findingPage(value:unknown): Finding[] {
  if (!record(value) || !Array.isArray(value.items) || value.items.length>30 || !value.items.every(isFinding) ||
      new Set(value.items.map(row=>row.id)).size!==value.items.length) throw Error('Invalid alarm feed')
  return value.items
}


export function useAlarmFeed(scope:string) {
  const sound = useAlarmSound(scope)
  const play = sound.play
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
      api<unknown>('/detections?page_size=30',{signal}).then(value => {
        if (current.signal.aborted) return
        const items = findingPage(value)
        const arrivals = items.filter(row => !initial && priority(row) && !seen.has(row.id))
        const incoming = arrivals.map(row => row.id)
        if (arrivals.length) play(arrivals.some(row => normalizeSeverity(row.severity) === 'critical') ? 'critical' : 'high')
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
  },[scope,play])
  return {...(scope && data.scope === scope ? data : empty),
    sound,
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
  const {sound} = feed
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
      <div className="alarm-audio">
        <button type="button" role="switch" aria-checked={sound.on} onClick={sound.toggle}>
          {sound.on ? <Volume2 size={17}/> : <VolumeX size={17}/>}
          {tr?'Alarm sesi':'Alarm sound'}
          <b aria-hidden="true">{sound.on ? (tr?'Açık':'On') : (tr?'Kapalı':'Off')}</b>
        </button>
        {sound.on && (sound.blocked
          ? <small role="status">{tr?'Ses etkinleşmedi. Sayfaya tıkla veya tarayıcı ses izinlerini kontrol et.':'Sound inactive. Click the page or check browser audio permissions.'}</small>
          : <>
            <button type="button" onClick={()=>sound.play('high')}><Play size={13}/>{tr?'Yükseği dinle':'Test high'}</button>
            <button type="button" onClick={()=>sound.play('critical')}><Play size={13}/>{tr?'Kritiği dinle':'Test critical'}</button>
          </>)}
      </div>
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
