import { useEffect, useId, useRef, useState } from 'react'
import { api } from '../services/http'
import { evidenceBrief } from './evidenceBrief'
import './assistant.css'

type Props = {
  language: 'tr' | 'en'
  pageHeading?: boolean
  apiRequest: (path: string, init?: RequestInit) => Promise<any>
}
type Evidence = { id: string, detail: string, hasHost?: boolean }
const unsafeText = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u
type Basis = { case_id: string, status: string, severity: string, policy: string }
type Turn = { brief?: ReturnType<typeof evidenceBrief>, question: string, filters?: string[], answer?: string, sources: Evidence[], basis?: Basis, note?: string, alertId?: string, origin?: number }
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i

// Python serializes microseconds. Date.parse alone rounds distinct evidence times to the same millisecond.
function micros(value: string) {
  const match = /^(\d{4}-\d\d-\d\d)T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.(\d{1,6}))?(?:Z|[+-]\d\d:\d\d)$/.exec(value)
  const ms = Date.parse(value)
  if (!match || !Number.isFinite(ms) || new Date(match[1]).toISOString().slice(0,10) !== match[1]) throw Error()
  return BigInt(ms) * 1000n + BigInt((match[2] ?? '').padEnd(6,'0').slice(3))
}

function parseReply(question: string, isCase: boolean, data: any, tr: boolean): Turn {
  if (isCase) {
    const {case_id, status, severity, policy} = data.basis
    const basis = {case_id, status, severity, policy}
    if (policy !== 'v1' || !['new','investigating','resolved','false-positive','open','closed','in_progress'].includes(status)
        || !['critical','high','medium','low','informational','info'].includes(severity)) throw Error()
    const values = [data.summary, data.recommendation, basis.status, basis.severity, basis.policy]
    if (basis.case_id !== question.toLowerCase() || data.execution !== 'disabled' || data.decision !== 'review' ||
        !values.every(v => typeof v === 'string' && v.trim() && !unsafeText.test(v))) throw Error()
    const model = data.model
    const note = model?.provider === 'ollama' && model.state === 'ok' && typeof model.text === 'string' && model.text.trim() && model.text.length <= 1200 && !unsafeText.test(model.text)
      ? (tr ? 'Model önerisi — ' : 'Model suggestion — ') + model.text
      : model?.state === 'model_missing'
        ? (tr ? 'Model bulunamadı. Yalnızca kural önerisi.' : 'Model missing. Rule guidance only.')
        : (tr ? 'Model yanıtı yok. Yalnızca kural önerisi.' : 'No model response. Rule guidance only.')
    return { question, basis, note, answer: [data.summary, data.recommendation].join(' '),
      sources: [{ id: question, detail: [basis.status, basis.severity, basis.policy].join(' · ') }] }
  }
  const query = question.replace(/İ/g, 'i').toLowerCase()
  const turkishQuery = question.replace(/I/g, 'ı').replace(/İ/g, 'i').toLowerCase()
  const reportPattern = /^(alarmı açıkla|explain alert|zaman çizelgesini göster|show timeline|cihaz ilişkilerini göster|show device relationships|olası kök nedeni açıkla|explain possible root cause|riski değerlendir|assess risk|yönetici raporu hazırla|prepare executive report) ([a-f0-9-]+)\??$/
  const report = reportPattern.exec(query) ?? reportPattern.exec(turkishQuery)
  if (report ? data.answer === undefined || data.report_type !== report[1] : data.report_type !== undefined) throw Error()
  if (!Array.isArray(data.items) || data.items.length > 50 || (data.alert_id !== undefined && data.answer === undefined)) throw Error()
  const devices = report && ['cihaz ilişkilerini göster','show device relationships'].includes(report[1])
  if (devices &&
      !data.items.some((row: Evidence & {host_id?: string}) => row.host_id?.trim())) throw Error()
  const times: bigint[] = []
  const sources = data.items.map((row: Record<string, unknown>) => {
    if (typeof row.event_time !== 'string' ||
        typeof row.event_type !== 'string' || !row.event_type.trim() ||
        typeof row.severity !== 'string' || !['critical','high','medium','low','info','informational'].includes(row.severity)) throw Error()
    times.push(micros(row.event_time))
    const fields = [row.event_time, row.event_type, row.host_id, row.severity].filter(v => v != null && v !== '')
    if (typeof row.id !== 'string' || !uuid.test(row.id) || !fields.length ||
        fields.some(v => typeof v !== 'string' || !v.trim() || unsafeText.test(v))) throw Error()
    return { id: row.id, detail: fields.join(' · '), hasHost: Boolean(row.host_id) }
  })
  const filters: string[] = []
  if (!report || data.criteria !== undefined) {
    const {start, end, severity, size} = data.criteria
    const en = /^(?:show|list) (?:(critical|high|medium|low) )?events (?:in|from) the last ([1-9]\d?) hours?(?: limit ([1-9]\d?))?\??$/.exec(query)
    const turPattern = /^son ([1-9]\d?) saat(?:teki| içinde| içindeki)? (?:(kritik|yüksek|orta|düşük) )?olayları (?:göster|listele)(?: ilk ([1-9]\d?))?\??$/
    const tur = turPattern.exec(query) ?? turPattern.exec(turkishQuery)
    if (!en && !tur) throw Error()
    const levels: Record<string,string> = {kritik:'critical',yüksek:'high',orta:'medium',düşük:'low'}
    const hours = Number(en?.[2] ?? tur?.[1])
    const level = tur ? levels[tur[2]] : en?.[1]
    const from = micros(start), until = micros(end)
    if (report || typeof start !== 'string' || typeof end !== 'string' ||
        until - from !== BigInt(hours * 3600000000) || hours > 24 || hours * size > 480 ||
        severity !== level || size !== Number(en?.[3] ?? tur?.[3] ?? 20) || size > 50 ||
        sources.length > size || times.some((time, i) =>
          time < from || time >= until ||
          (i > 0 && (time > times[i-1] || (time === times[i-1] &&
            data.items[i].id.toLowerCase() >= data.items[i-1].id.toLowerCase()))) ||
          (severity !== undefined && data.items[i].severity !== severity))) throw Error()
    if (!level) {
      for (const [turkish, english] of Object.entries(levels)) {
        if (data.items.some((row: {severity:string}) => row.severity === english)) {
          filters.push(tr ? `Son ${hours} saatteki ${turkish} olayları göster ilk ${size}`
            : `Show ${english} events in the last ${hours} hour${hours === 1 ? '' : 's'} limit ${size}`)
        }
      }
    }
  }
  if (new Set(sources.map((s: Evidence) => s.id.toLowerCase())).size !== sources.length) throw Error()
  if (data.answer !== undefined || data.alert_id !== undefined || data.source_ids !== undefined) {
    if (data.execution !== 'disabled' || typeof data.answer !== 'string' ||
        !data.answer.trim() || unsafeText.test(data.answer) || !sources.length || !Array.isArray(data.source_ids) ||
        data.source_ids.length !== sources.length ||
        sources.some((source: Evidence, i: number) => source.id !== data.source_ids[i]) ||
        typeof data.alert_id !== 'string' || !uuid.test(data.alert_id) ||
        times.some((time, i) => i > 0 && time < times[i-1]) ||
        report?.[2] !== data.alert_id) throw Error()
    return { question, sources, brief: evidenceBrief(data.items, data.answer, !!devices),
      alertId: data.alert_id, answer: data.answer }
  }
  return { question, sources, brief: evidenceBrief(data.items), filters }
}

export default function Assistant({ language, apiRequest = api, pageHeading = false }: Pick<Props, 'language'> & Partial<Props>) {
  const tr = language === 'tr'
  const prefix = useId()
  const input = useRef<HTMLInputElement>(null)
  const current = useRef<AbortController | null>(null)
  const [isCase, setCase] = useState(false)
  const [origin, setOrigin] = useState<number>()
  const [draft, setDraft] = useState('')
  const [turns, setTurns] = useState<Turn[]>([])
  const [state, setState] = useState<'idle'|'busy'|'error'|'cancelled'>('idle')
  const busy = state === 'busy'
  const question = draft.trim()
  const invalid = isCase && !uuid.test(question)
  useEffect(() => () => current.current?.abort(), [])

  function cancel() {
    current.current?.abort()
    current.current = null
    setState('cancelled')
    input.current?.focus()
  }

  async function send() {
    if (current.current || !question || invalid) return
    const controller = new AbortController()
    current.current = controller
    setState('busy')
    input.current?.focus()
    try {
      const data = await apiRequest(isCase ? '/cases/' + question + '/advice' : '/event-search/natural', {
        method: 'POST', signal: controller.signal,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(isCase ? { decision: 'review', language } : { question })
      })
      if (controller.signal.aborted) return
      const turn = parseReply(question, isCase, data, tr)
      if (turn.alertId) turn.origin = origin
      setOrigin(undefined)
      setTurns(previous => [...previous, turn])
      setDraft('')
      setState('idle')
    } catch {
      if (!controller.signal.aborted) setState('error')
    } finally {
      if (current.current === controller) current.current = null
    }
  }

  function suggest(prompt: string, id: string, source?: number) {
    setOrigin(source)
    setCase(false)
    setDraft(prompt + ' ' + id)
    setState('idle')
    input.current?.focus()
  }

  const label = tr ? 'İnceleme asistanı' : 'Investigation assistant'
  return <section className="panel xdr-assistant" lang={language} aria-label={label}
    onKeyDown={e => {
      if (busy && e.key === 'Escape') { e.stopPropagation(); cancel() }
    }}>
    {pageHeading ? <h1 className="workspace-module-title">{label}</h1> : <h2>{label}</h2>}
    <p>{tr ? 'Sonuçlar kesin kanıt değildir. Kaynakları doğrulayın. Otomatik işlem yapılmaz.'
      : 'Results are inconclusive. Verify the sources. No action runs automatically.'}</p>
    <div role="log" aria-label={tr ? 'Sohbet' : 'Conversation'}>
      {turns.map(({brief, question, filters, answer, sources, basis, note, alertId, origin}, i) => {
        const target = (j: number) => prefix + '-source-' + i + '-' + j
        return <article key={i} id={prefix + '-turn-' + i} tabIndex={-1}>
          <strong>{question}</strong>
          <p>{answer ?? (sources.length ? (tr ? 'Dönen olay sayısı ' : 'Events returned ') + sources.length
            : (tr ? 'Eşleşen olay yok.' : 'No matching events.'))}</p>
          {brief && <details>
            <summary>{tr ? 'Gösterilen kanıtların özeti' : 'Visible evidence summary'}</summary>
            <p>{tr ? 'Kritik' : 'Critical'} {brief.critical} · {tr ? 'Yüksek' : 'High'} {brief.high} · {tr ? 'Farklı cihaz kimliği' : 'Distinct host IDs'} {brief.hosts}</p>
            {brief.missing > 0 && <p>{tr ? 'Cihaz kimliği eksik kayıt' : 'Rows missing a host ID'} · {brief.missing}</p>}
            {brief.cited !== undefined && <p>{tr ? 'Yanıtta atıf yapılan kayıt' : 'Rows cited in answer'} · {brief.cited}/{sources.length}</p>}
            {brief.uncitedPriority > 0 && <p>{tr ? 'Atıf yapılmayan kritik veya yüksek önem düzeyindeki kayıt' : 'Uncited critical or high severity rows'} · {brief.uncitedPriority}</p>}
            {brief.priority >= 0 && <button type="button" onClick={() => document.getElementById(target(brief.priority))?.focus()}>
              {tr ? 'En yüksek öncelikli kayda git' : 'Go to highest priority record'} · {brief.priority + 1}
            </button>}
            <p>{tr ? 'Yalnızca bu yanıttaki kayıtlar sayıldı. Atıflar, yorumun doğruluğunu kanıtlamaz.' : 'Counts cover only this response. Citations do not establish that the interpretation is correct.'}</p>
          </details>}
          {note && <aside><bdi>{note}</bdi></aside>}
          {basis && <CaseActions basis={basis} apiRequest={apiRequest} language={language}
            onReview={() => {
              setOrigin(undefined)
              setCase(true)
              setDraft(basis.case_id)
              setState('idle')
              input.current?.focus()
            }}
            busy={busy} onAlert={id => suggest(tr ? 'Alarmı açıkla' : 'Explain alert', id, i)}/>}
          {alertId && <>
            {origin !== undefined && <button onClick={() =>
              document.getElementById(prefix + '-turn-' + origin)?.focus()
            }>{tr ? 'Kaynak vakaya dön' : 'Back to source case'}</button>}
            {(tr ? ['Zaman çizelgesini göster', 'Riski değerlendir', 'Cihaz ilişkilerini göster',
              'Olası kök nedeni açıkla', 'Yönetici raporu hazırla']
              : ['Show timeline', 'Assess risk', 'Show device relationships',
                'Explain possible root cause', 'Prepare executive report'])
              .filter(prompt => !question.toLocaleLowerCase(language).startsWith(prompt.toLocaleLowerCase(language)) &&
                (!['Show device relationships','Cihaz ilişkilerini göster'].includes(prompt) || sources.some(s => s.hasHost)))
              .map(prompt => <button key={prompt} disabled={busy}
                onClick={() => suggest(prompt, alertId, origin)}>{prompt}</button>)}
          </>}
          {!basis && !alertId && <button disabled={busy} onClick={() => {
            setOrigin(undefined)
            setCase(false)
            setDraft(question)
            setState('idle')
            input.current?.focus()
          }}>{tr ? 'Aramayı düzenle' : 'Refine search'}</button>}
          {filters?.map(filter => <button key={filter} disabled={busy} onClick={() => {
            setOrigin(undefined)
            setCase(false)
            setDraft(filter)
            setState('idle')
            input.current?.focus()
          }}>{filter}</button>)}
          {sources.map((_,j) => <a key={j} href={'#' + target(j)} onClick={event => {
            event.preventDefault()
            document.getElementById(target(j))?.focus()
          }}>
            {tr ? 'Kanıt' : 'Evidence'} {j+1}
          </a>)}
          {sources.map((source,j) => <p key={j} tabIndex={-1} id={target(j)}>
            <code>{source.id}</code> · <bdi>{source.detail}</bdi>
          </p>)}
        </article>
      })}
    </div>
    <form onSubmit={e => { e.preventDefault(); void send() }}>
      <select aria-label={tr ? 'İstek türü' : 'Request type'} disabled={busy}
        value={isCase ? 'case' : 'events'} onChange={e => {
          setOrigin(undefined)
          setCase(e.target.value === 'case')
          setDraft('')
          setState('idle')
        }}>
        <option value="events">{tr ? 'Olay arama' : 'Event search'}</option>
        <option value="case">{tr ? 'Vaka önerisi' : 'Case advice'}</option>
      </select>
      <input ref={input} readOnly={busy} maxLength={160} value={draft} autoComplete="off"
        aria-label={isCase ? (tr ? 'Vaka UUID' : 'Case UUID') : (tr ? 'Soru' : 'Question')}
        aria-describedby={prefix + '-hint'} aria-invalid={!!question && invalid}
        onChange={e => { setOrigin(undefined); setDraft(e.target.value); setState('idle') }}
        onKeyDown={e => {
          if (e.key === 'Enter' && !e.nativeEvent.isComposing) { e.preventDefault(); void send() }
        }}/>
      {busy ? <button type="button" className="secondary" onClick={cancel}>{tr ? 'İptal' : 'Cancel'} (Esc)</button>
        : <button className="primary" disabled={!question || invalid}>{tr ? 'Gönder' : 'Send'}</button>}
    </form>
    <small id={prefix + '-hint'}>{isCase ? (tr ? 'Geçerli bir vaka UUID’si girin.' : 'Enter a valid case UUID.')
      : (tr ? 'Örnek soru — Son 24 saatteki kritik olayları göster' : 'Example query — Show critical events in the last 24 hours')}</small>
    {!isCase && <small>{tr
      ? 'Sonuna alarm UUID ekleyin — Alarmı açıkla, Zaman çizelgesini göster, Cihaz ilişkilerini göster, Olası kök nedeni açıkla, Riski değerlendir, Yönetici raporu hazırla'
      : 'Append an alert UUID — Explain alert, Show timeline, Show device relationships, Explain possible root cause, Assess risk, Prepare executive report'}</small>}
    <div role="status">{busy ? <><progress aria-label={label}/>{isCase
      ? (tr ? 'Vaka ve AI önerisi inceleniyor…' : 'Reviewing case and AI guidance…')
      : (tr ? 'Yükleniyor…' : 'Loading…')}</>
      : state === 'cancelled' && (tr ? 'İptal edildi.' : 'Cancelled.')}</div>
    {state === 'error' && <p role="alert">{tr ? 'Yanıt alınamadı. Girdiyi ve erişiminizi kontrol edip tekrar deneyin.'
      : 'Request failed. Check your input and access, then retry.'}</p>}
  </section>
}


function CaseActions({basis, apiRequest, language, busy, onAlert, onReview}: Props & {
  onReview: () => void
  basis: Basis, busy: boolean, onAlert: (id: string) => void
}) {
  const id = basis.case_id
  const tr = language === 'tr'
  const [pending, setPending] = useState(false)
  const [saved, setSaved] = useState('')
  const [detail, setDetail] = useState('')
  const [alerts, setAlerts] = useState<string[]>([])
  const [stale, setStale] = useState(false)
  const [failed, setFailed] = useState(false)

  async function request(decision?: 'accept'|'reject') {
    setPending(true)
    setFailed(false)
    try {
      const path = '/cases/' + id
      if (decision) {
        const result = await apiRequest(path + '/advice', {
          method: 'POST', headers: {'Content-Type':'application/json'},
          body: JSON.stringify({decision, language, basis})
        })
        if (Object.entries(basis).some(([key,value]) => result.basis?.[key] !== value) || result.decision !== decision ||
            result.execution !== 'disabled') throw Error()
        setSaved(decision)
      } else {
        setDetail('')
        setAlerts([])
        const row = await apiRequest(path)
        if (row.id !== id || ![row.title,row.status,row.severity].every(v =>
          typeof v === 'string' && v.trim() && !unsafeText.test(v))) throw Error()
        setStale(row.status !== basis.status || row.severity !== basis.severity)
        if (Array.isArray(row.detections)) {
          const ids = new Set<string>()
          for (const detection of row.detections) {
            if (typeof detection?.id === 'string' && uuid.test(detection.id)) ids.add(detection.id.toLowerCase())
          }
          setAlerts([...ids])
        }
        setDetail([row.title,row.status,row.severity].join(' · '))
      }
    } catch {
      setFailed(true)
    } finally {
      setPending(false)
    }
  }
  return <fieldset disabled={pending}>
    <legend>{tr ? 'Öneri geri bildirimi' : 'Advice feedback'}</legend>
    {!saved && !stale && <>
      <button onClick={() => void request('accept')}>{tr ? 'Yararlı' : 'Helpful'}</button>
      <button onClick={() => void request('reject')}>{tr ? 'Yararsız' : 'Unhelpful'}</button>
    </>}
    <button onClick={() => void request()}>{tr ? 'Vakaya dön' : 'Return to case'}</button>
    <div aria-live="polite">
      {pending && (tr ? 'Bekleniyor…' : 'Waiting…')}
      {stale && (tr ? 'Vaka değişti. Yeniden analiz edin.' : 'Case changed. Request a new review.')}
      {saved && (tr ? 'Geri bildirim kaydedildi.' : 'Feedback saved.')}
      {detail && <p><bdi>{detail}</bdi> <a href="#/cases">{tr ? 'Vakalar' : 'Cases'}</a></p>}
    </div>
    {stale && <button disabled={busy} onClick={onReview}>
      {tr ? 'Vaka kimliğini yeniden analiz için doldur' : 'Fill case ID for a new review'}
    </button>}
    {alerts.map(key => <button key={key} disabled={busy} onClick={() => onAlert(key)}>
      {tr ? 'Alarmı açıkla' : 'Explain alert'} {key}
    </button>)}
    {failed && <p role="alert">{tr ? 'İstek doğrulanamadı.' : 'Could not verify response.'}</p>}
  </fieldset>
}
