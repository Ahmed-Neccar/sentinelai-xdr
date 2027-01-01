import { consistentSummary, count } from '../../services/summary'
import SummaryReports from '../../SummaryReports'
import { useContext } from 'react'
import { AlarmContext, AlarmStrip, useAlarmFeed } from './Alarms'
import {localDate} from '../../format'
import {Welcome} from '../../Welcome'
import DashboardLayout from './DashboardLayout'
import { Operations, type Readiness } from './Operations'
import { useCallback, useEffect, useId, useMemo, useState } from 'react'
import { Activity, BriefcaseBusiness, ChevronDown, Radar, Server, ShieldAlert } from 'lucide-react'
import Pulse from '../../components/viz/Pulse'
import RiskGauge from '../../components/viz/RiskGauge'
import Spotlight from '../../components/viz/Spotlight'
import { MitreBadge, SeverityPill } from '../../components/viz/badges'
import { SEVERITY_ORDER, normalizeSeverity } from '../../design/severity'
import { translate, type Language } from '../../i18n'
import { api } from '../../services/http'
import { LIFECYCLE_STEPS, lifecycleOf, responses, type ResponseAction } from '../../services/responses'
import ForensicDrawer from '../detections/ForensicDrawer'
import SystemHealth from '../../SystemHealth'

type Row = Record<string, any>
type FeedSnapshot<T> = { items: T[] | null; phase: 'loading' | 'ready' | 'failed' }
const beginFeed = <T,>(previous: FeedSnapshot<T>): FeedSnapshot<T> => ({...previous, phase:'loading'})
const failFeed = <T,>(previous: FeedSnapshot<T>): FeedSnapshot<T> => ({...previous, phase:'failed'})
function validRows(value: unknown): value is Row[] {
  return Array.isArray(value) && value.every(row => row !== null && typeof row === 'object' && !Array.isArray(row))
}


const SEVERITY_WEIGHT = { critical: 40, high: 20, medium: 8, low: 2, informational: 0 }

/** A single 0 to 100 figure for the gauge: the latest findings weighted by severity. Not a probability. */
export function riskIndex(findings: Row[]): number {
  const total = findings.reduce((sum, finding) => sum + SEVERITY_WEIGHT[normalizeSeverity(finding.severity)], 0)
  return Math.min(100, total)
}

export default function BentoOverview({ roles=[], storage='dashboard', language, setSection, setError, canWrite = false }: { roles?:string[]; storage?:string; canWrite?: boolean; language: Language; setSection: (section: any) => void; setError: (message: string) => void }) {
  const t = (text: string) => translate(text, language)
  const tr = language === 'tr'
  const metricId = useId()
  const locale = language === 'tr' ? 'tr-TR' : 'en-US'
  const [readiness,setReadiness] = useState<Readiness|null>(null)
  const [stale,setStale] = useState(false)
  const [summary, setSummary] = useState<Row | null>(null)
  const shared = useContext(AlarmContext)
  const standalone = useAlarmFeed(shared ? '' : storage)
  const feed = shared ?? standalone
  const findings = feed.items
  const [sensorFeed, setSensorFeed] = useState<FeedSnapshot<Row>>({items:null,phase:'loading'})
  const [actionFeed, setActionFeed] = useState<FeedSnapshot<ResponseAction>>({items:null,phase:'loading'})
  const sessions = sensorFeed.items ?? []
  const actions = actionFeed.items ?? []
  const [loading, setLoading] = useState(true)
  const [detail, setDetail] = useState<{ id: string; title: string } | null>(null)
  const closeDetail = useCallback(() => setDetail(null), [])
  const [open, setOpen] = useState<string | null>(null)

  const load = useCallback((cycle: AbortSignal) => {
    setLoading(true)
    setSensorFeed(beginFeed)
    setActionFeed(beginFeed)
    const signal = AbortSignal.any([cycle, AbortSignal.timeout(12000)])
    const health = AbortSignal.any([cycle, AbortSignal.timeout(5000)])
    void api<Row>('/dashboard/summary', { signal }).then(value => {
      if (cycle.aborted) return
      if (!consistentSummary(value)) {
        setStale(true)
        setLoading(false)
        return
      }
      setSummary(value)
      setStale(false)
      setLoading(false)
    }, error => {
      if (cycle.aborted) return
      setStale(true)
      setLoading(false)
      setError(error instanceof Error ? error.message : 'Unable to load overview')
    })
    void api<Readiness>('/ready', { signal: health }).then(
      value => { if (!cycle.aborted) setReadiness(value) },
      () => { if (!cycle.aborted) setReadiness(null) },
    )
    // Role-limited panels must never hold up the summary or readiness.
    void api<Row[]>('/ingest/live/sessions?page_size=25', { signal }).then(
      value => { if (!cycle.aborted) {
        if (validRows(value) && value.every(row => typeof row.id === 'string' && typeof row.state === 'string')) setSensorFeed({items:value,phase:'ready'})
        else setSensorFeed(failFeed)
      } }, () => { if (!cycle.aborted) setSensorFeed(failFeed) })
    void responses.recent(signal).then(
      value => { if (!cycle.aborted) {
        if (validRows(value?.items) && value.items.every(row => typeof row.id === 'string' && typeof row.status === 'string' && typeof row.action_type === 'string' && typeof row.target === 'string')) setActionFeed({items:value.items,phase:'ready'})
        else setActionFeed(failFeed)
      } }, () => { if (!cycle.aborted) setActionFeed(failFeed) })
  }, [setError])
  useEffect(() => {
    let controller = new AbortController()
    void load(controller.signal)
    const timer = window.setInterval(() => {
      controller.abort()
      controller = new AbortController()
      void load(controller.signal)
    }, 15000)
    return () => { controller.abort(); window.clearInterval(timer) }
  }, [load])

  const grouped = useMemo(() => SEVERITY_ORDER.map(level => ({ level, items: findings.filter(f => normalizeSeverity(f.severity) === level) })).filter(group => group.items.length), [findings])
  const online = sessions.filter(row => row.state === 'online')
  const risk = riskIndex(findings)
  const when = (value?: string) => (value ? localDate(value, locale) : '—')
  const missingCount = tr ? 'Sayı alınamadı' : 'Count unavailable'
  const pastCount = tr ? 'Son doğrulanan sayı (güncel değil)' : 'Last confirmed count (not current)'
  const events = count(summary?.event_count)
  const detections = count(summary?.detection_count)
  const cases = count(summary?.open_cases)
  const feedLoading = tr ? 'Veriler yükleniyor…' : 'Loading feed…'
  const feedMissing = tr ? 'Akış alınamadı' : 'Feed unavailable'
  const feedPast = tr ? 'Son doğrulanan veriler (güncel değil)' : 'Last confirmed data (not current)'
  const sensorFeedback = sensorFeed.phase === 'ready' ? ''
    : sensorFeed.items === null ? (sensorFeed.phase === 'failed' ? feedMissing : feedLoading) : feedPast
  const actionFeedback = actionFeed.phase === 'ready' ? ''
    : actionFeed.items === null ? (actionFeed.phase === 'failed' ? feedMissing : feedLoading) : feedPast
  const riskFeedback = feed.failed ? (feed.updated ? feedPast : feedMissing) : !feed.updated ? feedLoading : ''


  return (
    <div className="content bento-content">
      {detail && <ForensicDrawer finding={detail} language={language} canWrite={canWrite} close={closeDetail} />}
      <div className="heading">
        <div>
          <div className="eyebrow">{t('DAILY SECURITY SUMMARY')}</div>
          <h1>{t('Your security, at a glance.')}</h1>
          <p>{sensorFeed.phase === 'ready' && online.length ? t('Your sensors are reporting. Here is what may need your attention.') : t('Review your workspace status and the latest security findings.')}</p>
        </div>
      </div>
      <AlarmStrip feed={feed} language={language} inspect={setDetail}/>
      {loading && !summary && !stale ? <p role="status" className="muted-note loading-lines">{t('Loading workspace data…')}</p> : (
        <>
        <section className="decision-summary">
          <h2>{tr?'Yönetici özeti':'Executive summary'}</h2>
          <p aria-live="polite" aria-atomic="true">{loading
            ? (tr?'Özet yenileniyor…':'Refreshing summary…')
            : !summary || stale
            ? (tr?'Güncel özet alınamadı.':'Current summary unavailable.')
            : (tr?'Açık vakalar':'Open cases')+' · '+(cases?.toLocaleString(locale) ?? '—')+'   /   '+(tr?'Bulgular':'Findings')+' · '+(detections?.toLocaleString(locale) ?? '—')}</p>
          {canWrite && <div>
            <strong>{tr?'Analist iş akışı':'Analyst workflow'}</strong>
            <button onClick={()=>setSection('Detections')}>{tr?'1. Bulguları sırala':'1. Prioritize findings'}</button>
            <button onClick={()=>setSection('Events')}>{tr?'2. Olayları incele':'2. Inspect events'}</button>
            <button onClick={()=>setSection('Cases')}>{tr?'3. Vakaları takip et':'3. Track cases'}</button>
          </div>}
        {roles.some(role=>['administrator','analyst','auditor'].includes(role))&&<details className="panel" style={{padding:12}}>
          <summary>{language==='tr'?'Özet rapor':'Summary report'}</summary>
          <SummaryReports roles={roles} tr={language==='tr'}/>
        </details>}
        </section>
        <Welcome openCases={()=>setSection('Cases')} key={storage+".tour"} storage={storage} tr={language==="tr"} count={loading || stale ? undefined : events}/>
        <DashboardLayout key={storage} storageKey={storage} language={language}>
          <section className="bento-card bento-risk" aria-label={t('Threat pulse and risk')}>
            <div className="bento-title"><Radar size={16} /> {t('Threat pulse')}</div>
             {feed.updated ? <RiskGauge value={risk} size={170} label={t('Risk index') + (riskFeedback ? ' · ' + riskFeedback : '')} /> : <p>—</p>}
            {riskFeedback && <p className="metric-freshness">{riskFeedback}</p>}
            <p className="muted-note">{t('Weighted by the severity of the latest findings. It is a guide for attention, not a probability of attack.')}</p>
          </section>

          <div className="bento-metrics">
            {[
              { icon: Activity, label: 'Events ingested', value: events, summaryCount: true, tone: 'info', note: 'All stored events' },
              { icon: ShieldAlert, label: 'Findings to review', value: detections, summaryCount: true, tone: 'warn', note: 'Review the latest findings', go: 'Detections' },
              { icon: BriefcaseBusiness, label: 'Open cases', value: cases, summaryCount: true, tone: 'accent', note: 'New or being investigated', go: 'Cases' },
              { icon: Server, label: 'Sensors reporting', value: sensorFeed.items === null ? undefined : online.length, tone: 'ok', note: `${sensorFeed.items === null ? '—' : sessions.length} ${!tr && sensorFeed.items !== null && sessions.length === 1 ? 'registered sensor session' : t('registered sensor sessions')}`, go: 'Sensors' },
            ].map(metric => {
              const value = metric.value?.toLocaleString(locale)
              const feedback = metric.summaryCount
                ? value === undefined ? missingCount : loading || stale ? pastCount : ''
                : sensorFeedback
              const description = [value, feedback].filter(Boolean).join(' · ')
              return <Spotlight key={metric.label} className={`bento-metric ${metric.tone}`}>
                <metric.icon size={18} aria-hidden="true" />
                <small>{t(metric.label)}</small>
                <strong>{value ?? '—'}</strong>
                {feedback && <span className="metric-freshness">{feedback}</span>}
                {metric.go && <span hidden id={`${metricId}-${metric.go}`}>{description}</span>}
                <span>{t(metric.note)}</span>
                {metric.go==='Sensors'&&<span className="metric-freshness">{tr?'Son 25 oturumla sınırlı':'Limited to the latest 25 sessions'}</span>}
                {metric.go && <button type="button" className="bento-link" aria-describedby={`${metricId}-${metric.go}`} onClick={() => setSection(metric.go)} aria-label={`${t(metric.label)}: ${t('open')}`} />}
              </Spotlight>
            })}
          </div>

          <section className="bento-card bento-findings" aria-label={t('Categorised findings')}>
            <div className="bento-title">
              <ShieldAlert size={16} aria-hidden="true" />
              <h2 style={{ margin: 0, font: 'inherit', color: 'inherit' }}>{t('Categorised findings')}</h2>
              <button type="button" className="secondary" onClick={() => setSection('Detections')}>{t('View all')} <span aria-hidden="true">→</span></button>
            </div>
            {riskFeedback && <p className="metric-freshness">{riskFeedback}</p>}
            {!!feed.updated && !feed.failed && grouped.length === 0 && <p className="muted-note">{t('No detections yet. Import sample telemetry to get started.')}</p>}
            {grouped.map(group => (
              <div className="finding-group" key={group.level}>
                <h3><SeverityPill severity={group.level} label={t(group.level)} /> <span>{group.items.length}</span></h3>
                {group.items.slice(0, 4).map(finding => {
                  const expanded = open === finding.id
                  return (
                    <article className={`finding-row ${feed.unread.includes(finding.id) ? 'unread' : ''} ${expanded ? 'open' : ''}`} key={finding.id}>
                      <button type="button" className="finding-head" aria-expanded={expanded} onClick={() => {feed.read(finding.id); setOpen(expanded ? null : finding.id)}}>
                        <ChevronDown size={16} aria-hidden="true" />
                        <b>{finding.title}</b>
                        <span className="finding-level">{t(group.level)}</span>
                        <time>{when(finding.created_at)}</time>
                      </button>
                      {expanded && (
                        <div className="finding-body">
                          <p>{finding.summary || t('A security rule noticed an unusual activity.')}</p>
                          {!!finding.mitre?.length && <div className="mitre-row">{finding.mitre.map((item: any, position: number) => <MitreBadge key={position} item={item} />)}</div>}
                          <button type="button" className="primary" aria-haspopup="dialog"
                            onClick={event => {
                              event.currentTarget.focus()
                              setDetail({ id: finding.id, title: finding.title })
                            }}>{t('Investigate in detail')}</button>
                        </div>
                      )}
                    </article>
                  )
                })}
              </div>
            ))}
          </section>

          <section className="bento-card bento-sensors" aria-label={t('Live sensor health')}>
            <div className="bento-title"><Server size={16} /> {t('Live sensor health')}</div>
            {sensorFeedback && <p className="metric-freshness">{sensorFeedback}</p>}
            {sensorFeed.phase === 'ready' && sessions.length === 0 && <p className="muted-note">{t('No sensor is currently reporting')}</p>}
            <ul className="sensor-health">
              {sessions.slice(0, 6).map(row => {
                const isOnline = row.state === 'online'
                const sensorLabel=isOnline?t('online'):row.state==='stopped'?(tr?'Durduruldu':'Stopped'):row.state==='stale'?(tr?'Güncel sinyal doğrulanamadı':'Current signal unverified'):(tr?'Durum bilinmiyor':'Status unknown')
                return (
                  <li key={row.id}>
                    <Pulse online={isOnline} label={sensorLabel} />
                    <div><b>{row.host_name || row.source_name}</b><small>{sensorLabel} · {when(row.last_heartbeat_at)}</small></div>
                  </li>
                )
              })}
            </ul>
          </section>

          <section className="bento-card bento-actions" aria-label={t('Recent response actions')}>
            <div className="bento-title"><ShieldAlert size={16} /> {t('Recent response actions')} <button type="button" className="secondary" onClick={() => setSection('Cases')}>{t('Cases')} →</button></div>
            {actionFeedback && <p className="metric-freshness">{actionFeedback}</p>}
            {actionFeed.phase === 'ready' && actions.length === 0 && <p className="muted-note">{t('No response actions yet.')}</p>}
            <ul className="action-list">
              {actions.slice(0, 5).map(item => {
                const state = lifecycleOf(item)
                const step = state.failedAt !== undefined ? t('Failed') : t(({ proposed: 'Proposed', approved: 'Approved', dispatched: 'Dispatched', executed: 'Executed' })[LIFECYCLE_STEPS[Math.min(state.index, 3)]])
                return (
                  <li key={item.id}>
                    <span className={`action-state ${state.failedAt !== undefined ? 'bad' : state.index >= 3 ? 'good' : ''}`}>{step}</span>
                    <div><b>{t(item.action_type === 'block_source_ip' ? 'IP block' : item.action_type === 'isolate_host' ? 'Host isolation' : 'Account disable')}</b><small><code>{item.target}</code> · {when(item.created_at)}</small></div>
                  </li>
                )
              })}
            </ul>
          </section>
          <Operations language={language} data={summary?.ingestion} generated={summary?.generated_at} stale={stale} readiness={readiness}/>
          <div className="bento-health"><SystemHealth language={language} apiRequest={api} /></div>
        </DashboardLayout></>
      )}
    </div>
  )
}
