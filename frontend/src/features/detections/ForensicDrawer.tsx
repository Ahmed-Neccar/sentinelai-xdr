import {localDate} from '../../format'
import { AnalystFeedback } from './AnalystFeedback'
import { RiskContext } from './RiskContext'
import { Assets, chronological } from './Assets'
import { RuleEvidence } from './RuleEvidence'
import { useEffect, useRef, useState } from 'react'
import { Activity, Copy, Fingerprint, Globe, KeyRound, Terminal } from 'lucide-react'
import Drawer from '../../components/ui/Drawer'
import Tabs from '../../components/ui/Tabs'
import { useScopedLenis } from '../../components/ui/useScopedLenis'
import RiskGauge from '../../components/viz/RiskGauge'
import { MitreBadge, SeverityPill } from '../../components/viz/badges'
import { normalizeSeverity } from '../../design/severity'
import { translate, type Language } from '../../i18n'
import { detections, type DetectionDetail, type EvidenceEvent } from '../../services/detections'
import { validFinding } from '../../services/evidence'

const baseName = (path: unknown) => (typeof path === 'string' ? path.split(/[\\/]/).pop() || path : '')

/** The risk gauge wants 0 to 100; detectors report either a 0 to 1 probability or a 0 to 100 score. */
export const riskPercent = (score: unknown, severity?: unknown): number => {
  const value = score === null || score === undefined ? NaN : Number(score)
  if (Number.isFinite(value) && value >= 0) return value <= 1 ? value * 100 : Math.min(100, value)
  // Rule detections carry no numeric score: the gauge then shows where the severity sits on the scale.
  return ({ critical: 90, high: 70, medium: 45, low: 20, informational: 5 } as Record<string, number>)[normalizeSeverity(severity)]
}

const EVENT_ICON = (type: string) => (type.startsWith('auth.') ? KeyRound : type === 'process.start' ? Terminal : type.startsWith('net.') ? Globe : Activity)

/** Slide-over investigation of one finding: summary and risk, timeline, process and network, raw record. */
type DrawerProps = { canWrite?: boolean; finding: { id: string; title?: string }; language: Language; close: () => void }

export default function ForensicDrawer(props: DrawerProps) {
  return <FindingView key={props.finding.id} {...props} />
}

function FindingView({ finding, language, close, canWrite = false }: DrawerProps) {
  const t = (text: string) => translate(text, language)
  const locale = language === 'tr' ? 'tr-TR' : 'en-US'
  const [detail, setDetail] = useState<DetectionDetail | null>(null)
  const [error, setError] = useState('')
  const [tab, setTab] = useState('summary')
  const [copy, setCopy] = useState<'idle'|'pending'|'done'|'failed'>('idle')
  const reading = useRef<HTMLDivElement>(null)
  const readingInner = useRef<HTMLDivElement>(null)
  useScopedLenis(reading, readingInner)

  useEffect(() => {
    let alive = true
    detections.get(finding.id).then(value => {
      if (!alive) return
      if (validFinding(value, finding.id)) setDetail(value)
      else setError(t('Unable to load this finding'))
    }).catch(() => { if (alive) setError(t('Unable to load this finding')) })
    return () => { alive = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [finding.id])

  const when = (value?: string) => (value ? localDate(value, locale) : '—')
  const events: EvidenceEvent[] = chronological(detail?.evidence_events ?? [])
  const network = events.filter(event => event.src_ip || event.dst_ip)
  const processes = events.filter(event => event.event_type === 'process.start' || event.attributes?.process_name)
  const accounts = events.filter(event => event.event_type.startsWith('auth.'))
  const label = (type: string) => t(({ 'net.conn': 'Network connection', 'auth.success': 'Successful sign-in', 'auth.failure': 'Failed sign-in', 'process.start': 'Program started' } as Record<string, string>)[type] ?? type)

  const summary = (
    <div className="reading" ref={reading}>
      <div ref={readingInner}>
        <div className="forensic-top">
          {detail?.score_kind==='isolation_forest_decision_function' || (detail?.score ?? 0)<0
            ? <div><b>{language==='tr'?'Karar puanı':'Decision score'}</b><p>{detail?.score ?? '—'}</p></div>
            : <RiskGauge value={riskPercent(detail?.score, detail?.severity)} label={t('Risk')} />}
          <div className="forensic-facts">
            <SeverityPill severity={detail?.severity} label={t(String(detail?.severity ?? ''))} />
            <p className="forensic-summary">{detail?.summary || t('A security rule noticed an unusual activity.')}</p>
            <dl>
              <dt>{t('Detected')}</dt><dd>{when(detail?.created_at)}</dd>
              <dt>{t('Detector')}</dt><dd>{detail?.rule_id ? `${detail.rule_id}${detail.rule_version ? ` v${detail.rule_version}` : ''}` : detail?.model_version || detail?.detector_kind || '—'}</dd>
              <dt>{t('Status')}</dt><dd>{detail?.status ?? '—'}</dd>
            </dl>
          </div>
        </div>
        {detail && <RiskContext detail={detail} language={language}/>}
        <h3 className="forensic-h">{t('ATT&CK mapping')}</h3>
        {detail?.mitre?.length
          ? <div className="mitre-row">{detail.mitre.map((item, position) => <MitreBadge key={position} item={item} />)}</div>
          : <p className="muted-note">{t('This rule does not declare an ATT&CK technique.')}</p>}
        {detail?.attribution_note && <p className="muted-note">{detail.attribution_note}</p>}
        <h3 className="forensic-h">{t('Evidence the rule used')}</h3>
        <RuleEvidence evidence={detail?.evidence} language={language} />
      </div>
    </div>
  )

  const incomplete = (detail?.linked_events?.length ?? 0) > events.length
  const timeline = <>
    {incomplete && <p role="status" className="muted-note">{language==='tr'
      ? 'Bazı bağlı olayların ayrıntıları alınamadı.'
      : 'Some linked event details are unavailable.'}</p>}
    {events.length
    ? <ol className="timeline">{events.map(event => {
      const Icon = EVENT_ICON(event.event_type)
      return (
        <li key={event.id}>
          <span className="timeline-dot"><Icon size={13} /></span>
          <div>
            <time dateTime={event.event_time}>{when(event.event_time)}</time>
            <b>{label(event.event_type)}</b>
            <small><code>{[event.src_ip && `${event.src_ip}${event.src_port ? ':' + event.src_port : ''}`, event.dst_ip && `${event.dst_ip}${event.dst_port ? ':' + event.dst_port : ''}`].filter(Boolean).join(' → ') || event.host_id || '—'}</code></small>
          </div>
        </li>
      )
    })}</ol>
    : !incomplete && <p role="status" className="muted-note">{t('No events are linked to this finding.')}</p>}
  </>

  const flows = (
    <div className="flows">
      <h3 className="forensic-h"><Globe size={14} /> {t('Network')}</h3>
      {network.length
        ? <div className="table-wrap"><table><thead><tr><th>{t('TIME')}</th><th>{t('SOURCE')}</th><th>{t('DESTINATION')}</th></tr></thead><tbody>{network.map(event => <tr key={event.id}><td>{when(event.event_time)}</td><td><code>{event.src_ip ?? '—'}{event.src_port ? `:${event.src_port}` : ''}</code></td><td><code>{event.dst_ip ?? '—'}{event.dst_port ? `:${event.dst_port}` : ''}</code></td></tr>)}</tbody></table></div>
        : <p className="muted-note">{t('No network details in the linked events.')}</p>}
      <h3 className="forensic-h"><Terminal size={14} /> {t('Programs')}</h3>
      {processes.length
        ? <div className="table-wrap"><table><thead><tr><th>{t('TIME')}</th><th>{t('PROGRAM')}</th><th>{t('STARTED BY')}</th></tr></thead><tbody>{processes.map(event => <tr key={event.id}><td>{when(event.event_time)}</td><td><code>{baseName(event.attributes?.process_name) || '—'}</code></td><td><code>{baseName(event.attributes?.parent_process_name) || '—'}</code></td></tr>)}</tbody></table></div>
        : <p className="muted-note">{t('No program details in the linked events.')}</p>}
      {accounts.length > 0 && <>
        <h3 className="forensic-h"><Fingerprint size={14} /> {t('Accounts')}</h3>
        <div className="table-wrap"><table><thead><tr><th>{t('TIME')}</th><th>{t('Account')}</th><th>{t('Result')}</th></tr></thead><tbody>{accounts.map(event => <tr key={event.id}><td>{when(event.event_time)}</td><td><code>{event.attributes?.username ?? '—'}</code></td><td>{t(String(event.attributes?.outcome ?? label(event.event_type)))}</td></tr>)}</tbody></table></div>
      </>}
    </div>
  )

  async function copyJson() {
    if (!detail || copy === 'pending') return
    setCopy('pending')
    try {
      await navigator.clipboard.writeText(JSON.stringify(detail, null, 2))
      setCopy('done')
    } catch {
      setCopy('failed')
    }
  }

  const raw = (
    <div className="raw">
      <button type="button" className="secondary" disabled={copy==='pending'} onClick={copyJson}>
        <Copy size={14} /> {copy==='done' ? t('Copied') : t('Copy JSON')}
      </button>
      {copy==='failed' && <p role="alert">{language==='tr'?'Kopyalama başarısız.':'Copy failed.'}</p>}
      <pre>{JSON.stringify(detail, null, 2)}</pre>
    </div>
  )

  return (
    <Drawer title={detail?.title ?? finding.title ?? t('Finding')} eyebrow={t('FORENSIC REVIEW')} closeLabel={t('Close')} onClose={close} width={720}>
      {error ? <p className="field-error" role="alert">{error}</p> : !detail ? <p role="status" className="muted-note">{t('Loading…')}</p> : (
        <Tabs
          label={t('Finding sections')}
          active={tab}
          onChange={setTab}
          items={[
            { id: 'summary', label: t('Summary & risk'), content: summary },
            { id: 'timeline', label: t('Forensic timeline'), content: timeline },
            { id: 'assets', label: language==='tr'?'Varlıklar':'Assets', content: <Assets events={events} language={language}/> },
            { id: 'flows', label: t('Process & network'), content: flows },
            { id: 'feedback', label: language==='tr'?'Geri bildirim':'Feedback', content: <AnalystFeedback detail={detail} language={language} canWrite={canWrite}/> },
            { id: 'raw', label: t('Raw JSON'), content: raw },
          ]}
        />
      )}
    </Drawer>
  )
}
