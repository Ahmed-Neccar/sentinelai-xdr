import { useEffect, useState } from 'react'
import { comparableCounts, count, type Metric } from './benchmarkMetrics'

type Benchmark = { methods: Record<string, Metric>; periods: { test: { entities: number; start?: unknown; end?: unknown } } }
type Runtime = { status: string; version?: string | null }
type Props = {
  language: 'tr' | 'en'
  apiRequest: (path: string, init?: RequestInit) => Promise<unknown>
}
type View = {
  source: Props['apiRequest']
  phase: 'loading' | 'ready' | 'failed'
  runtime: Runtime | null
  benchmark: Benchmark | null
  benchmarkState: 'available' | 'unavailable' | 'invalid'
}

const record = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
const runtimeStatuses = new Set(['disabled', 'loaded', 'missing', 'untrusted', 'invalid', 'error', 'unscoped'])
const ratio = (value: unknown): value is number =>
  typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1

function runtimeFrom(value: unknown): Runtime | null {
  if (!record(value) || typeof value.status !== 'string' || !runtimeStatuses.has(value.status)
    || (value.version != null && (typeof value.version !== 'string' || !value.version.trim()))
    || (value.status === 'loaded' && typeof value.version !== 'string')
    || (value.production_approved !== undefined && value.production_approved !== false)) return null
  return {status:value.status, version:value.version as string | null | undefined}
}

// Match the backend benchmark contract (#258). Do not coerce, default to 0, or
// render partial methods when a single required metric is malformed. JS counts
// must also be safely representable. Numeric overflow in JSON metadata is invalid.
function benchmarkFrom(value: unknown): Benchmark | null {
  if (!record(value) || !record(value.periods) || !record(value.periods.test)
    || !count(value.periods.test.entities) || value.periods.test.entities === 0
    || !record(value.methods) || Object.keys(value.methods).length === 0) return null
  if (('source' in value && value.source !== 'synthetic') ||
    ('production_approved' in value && value.production_approved !== false)) return null
  const methods: Record<string, unknown>[] = []
  for (const [name, row] of Object.entries(value.methods)) {
    if (!name.trim() || !record(row) || !count(row.fp) || row.fp > value.periods.test.entities
      || !ratio(row.precision) || !ratio(row.recall) || !ratio(row.f1) || !ratio(row.fpr)) return null
    methods.push(row)
  }
  if (!comparableCounts(methods, value.periods.test.entities)) return null
  const pending: unknown[] = [value]
  const seen = new Set<object>()
  while (pending.length) {
    const item = pending.pop()
    if (typeof item === 'number' && !Number.isFinite(item)) return null
    if (item !== null && typeof item === 'object' && !seen.has(item)) {
      seen.add(item)
      for (const child of Object.values(item)) pending.push(child)
    }
  }
  return value as unknown as Benchmark
}

const initial = (source: Props['apiRequest']): View => ({
  source, phase:'loading', runtime:null, benchmark:null, benchmarkState:'unavailable'
})

export default function MlStatus({ language, apiRequest }: Props) {
  const tr = language === 'tr'
  const t = (turkish: string, english: string) => tr ? turkish : english
  const [stored, setView] = useState<View>(() => initial(apiRequest))
  // Never carry previous snapshots across a replaced request/identity boundary.
  const view = stored.source === apiRequest ? stored : initial(apiRequest)
  const [refresh, setRefresh] = useState(0)
  useEffect(() => {
    let active = true
    setView(previous => previous.source === apiRequest
      ? {...previous, phase:'loading'} : initial(apiRequest))
    async function load() {
      try {
        const raw = await apiRequest('/ml/status')
        if (!active) return
        const runtime = runtimeFrom(raw)
        if (!runtime || !record(raw)) {
          setView(previous => ({...previous,phase:'failed'}))
          return
        }
        const lab = runtime.version === 'lab-counts-v1'
        const benchmark = lab ? null : benchmarkFrom(raw.benchmark)
        // Explicit null is the normal no-benchmark contract, including lab mode.
        // Missing/invalid payloads do not silently become empty/zero measurements.
        const benchmarkState = raw.benchmark === null ? 'unavailable' : benchmark ? 'available' : 'invalid'
        setView(previous => ({
          source:apiRequest, phase:'ready', runtime, benchmarkState,
          benchmark: benchmarkState === 'invalid' && !lab ? previous.benchmark : benchmark
        }))
      } catch {
        if (active) setView(previous => ({...previous,phase:'failed'}))
      }
    }
    void load()
    return () => { active = false }
  }, [apiRequest, refresh])

  const labels: Record<string, string> = {
    disabled: 'Kapalı', loaded: 'Model yüklendi', missing: 'Model dosyası eksik',
    untrusted: 'Güven doğrulanamadı', invalid: 'Geçersiz model', error: 'Kontrol başarısız',
    unscoped: 'Kuruluş eksik', threshold: 'Eşik', rules: 'Kurallar', forest: 'Isolation Forest',
  }
  const label = (key: string) => tr && Object.prototype.hasOwnProperty.call(labels,key)
    ? labels[key] : key === 'forest' ? 'Isolation Forest' : key
  const percent = (n: number) => n.toLocaleString(language, {style: 'percent', maximumFractionDigits: 2})
  const runtimeText = view.runtime ? [label(view.runtime.status), view.runtime.version].filter(Boolean).join(' ') : ''
  const report = view.benchmark
  const utcStamp=(value:unknown)=>{
    if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(value))return null
    const ms=Date.parse(value)
    if(!Number.isFinite(ms))return null
    const iso=new Date(ms).toISOString()
    return iso.slice(0,19)===value.slice(0,19)?iso:null
  }
  const periodStart=utcStamp(report?.periods.test.start),periodEnd=utcStamp(report?.periods.test.end)
  const staleReport = report && (view.phase !== 'ready' || view.benchmarkState !== 'available')
  const retry = t('Yeniden denemek için yenileyin.','Refresh to try again.')
  return <section aria-label="ML" style={{overflowWrap:'anywhere'}}>
    <h1 className="workspace-module-title">{t('Model durumu','Model status')}</h1>
    <p role="status" aria-label={t('ML durumu','ML status')} aria-live="polite" aria-atomic="true">
      <span>{view.phase === 'ready' ? runtimeText : view.phase === 'failed'
        ? t('Durum alınamadı','Status unavailable') : view.runtime
          ? t('Yenileniyor…','Refreshing…') : t('Kontrol ediliyor…','Checking…')}</span>
      {view.phase === 'failed' && <> · <span>{retry}</span></>}
    </p>
    {view.phase !== 'ready' && view.runtime && <p>
      <strong>{t('Son alınan model durumu (güncel değil)','Last available runtime status (not current)')}</strong>: <span>{runtimeText}</span>
    </p>}
    <button type="button" className="secondary" style={{minHeight:44}} disabled={view.phase === 'loading'} onClick={() => setRefresh(n => n + 1)}>{t('Yenile','Refresh')}</button>
    <p>{t('Üretim onayı yok. Sentetik deney kurulu modelin kalitesini doğrulamaz.',
      'No production approval. Synthetic results do not validate the installed model.')}</p>
    {view.phase === 'ready' && view.benchmarkState === 'invalid' &&
      <p role="alert"><span>{t('Ölçüm yok','Benchmark unavailable')}</span> · <span>{t('Geçersiz ölçüm verisi.','Invalid benchmark data.')} {retry}</span></p>}
    {view.phase === 'ready' && view.benchmarkState === 'unavailable' &&
      <p>{t('Ölçüm yok','Benchmark unavailable')}</p>}
    {report && <>
      {staleReport && <p><strong>{t('Son geçerli ölçüm (güncel değil)','Last valid benchmark (not current)')}</strong></p>}
      <h2 className="workspace-module-subtitle">{t('Sentetik sınama · varlık sayısı','Synthetic test · entities')} {report.periods.test.entities}</h2>
      <p>{t('Ölçüm tarihi bilinmiyor.','Measurement date unknown.')}</p>
      {periodStart&&periodEnd&&periodStart<=periodEnd&&<p>{t('Sentetik sınama dönemi:','Synthetic test period:')} {periodStart} – {periodEnd}</p>}
      {Object.entries(report.methods).map(([key, row]) => <p key={key}>
        <strong>{label(key)}</strong> · Precision {percent(row.precision)} · Recall {percent(row.recall)}
        {' · '}F1 {percent(row.f1)} · FPR {percent(row.fpr)} · {t('Yanlış alarm','False positives')} {row.fp}
        {row.fn !== undefined && row.tp !== undefined && <span style={{display:'block'}}>
          {t('Kaçırılan pozitifler', 'False negatives')} {row.fn} / {row.fn + row.tp}
          {' · '}FNR {percent(row.fn / (row.tp + row.fn))}
        </span>}
      </p>)}
      <p>{t('Isolation Forest olağandışı olay sayılarını işaretler. Recall yakalanan saldırganların, FPR yanlış işaretlenen normal varlıkların oranıdır.',
        'Isolation Forest flags unusual event counts. Recall measures the share of attackers detected. FPR measures the share of benign entities flagged.')}</p>
    </>}
  </section>
}
