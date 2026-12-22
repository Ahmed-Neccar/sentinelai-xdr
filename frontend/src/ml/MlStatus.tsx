import { useEffect, useState } from 'react'

type Metric = { precision: number; recall: number; f1: number; fpr: number; fp: number }
type Status = {
  status: string
  version?: string
  benchmark?: { methods: Record<string, Metric>; periods: { test: { entities: number } } }
}
type Props = {
  language: 'tr' | 'en'
  apiRequest: (path: string, init?: RequestInit) => Promise<any>
}

export default function MlStatus({ language, apiRequest }: Props) {
  const tr = language === 'tr'
  const [data, setData] = useState<Status | null>()
  const [refresh, setRefresh] = useState(0)
  useEffect(() => {
    let active = true
    setData(undefined)
    apiRequest('/ml/status').then(value => {
      if (active) setData(value)
    }).catch(() => { if (active) setData(null) })
    return () => { active = false }
  }, [apiRequest, refresh])

  const labels: Record<string, string> = {
    disabled: 'Kapalı', loaded: 'Model yüklendi', missing: 'Model dosyası eksik',
    untrusted: 'Güven doğrulanamadı', invalid: 'Geçersiz model', error: 'Kontrol başarısız',
    unscoped: 'Kuruluş eksik', threshold: 'Eşik', rules: 'Kurallar', forest: 'Isolation Forest',
  }
  const label = (key: string) => tr ? labels[key] ?? key : key === 'forest' ? 'Isolation Forest' : key
  const percent = (n: number) => Number.isFinite(n)
    ? n.toLocaleString(language, {style: 'percent', maximumFractionDigits: 2}) : '—'
  const report = data?.benchmark
  return <section aria-label="ML" style={{overflowWrap:'anywhere'}}>
    <h3>{tr ? 'Model durumu' : 'Model status'}</h3>
    <p role="status">{data ? [label(data.status), data.version].join(' ')
      : data === null ? (tr ? 'Durum alınamadı' : 'Status unavailable') : (tr ? 'Kontrol ediliyor…' : 'Checking…')}</p>
    <button type="button" onClick={() => setRefresh(n => n + 1)}>{tr ? 'Yenile' : 'Refresh'}</button>
    <p>{tr ? 'Üretim onayı yok. Sentetik deney kurulu modelin kalitesini doğrulamaz.'
      : 'No production approval. Synthetic results do not validate the installed model.'}</p>
    {report ? <>
      <h4>{tr ? 'Sonraki dönem · sentetik varlık sayısı' : 'Later period · synthetic entities'} {report.periods.test.entities}</h4>
      {Object.entries(report.methods).map(([key, row]) => <p key={key}>
        <strong>{label(key)}</strong> · Precision {percent(row.precision)} · Recall {percent(row.recall)}
        {' · '}F1 {percent(row.f1)} · FPR {percent(row.fpr)} · {tr ? 'Yanlış alarm' : 'False positives'} {row.fp}
      </p>)}
      <p>{tr ? 'Isolation Forest olağandışı olay sayılarını işaretler. Recall yakalanan saldırganların, FPR yanlış işaretlenen normal varlıkların oranıdır.'
        : 'Isolation Forest flags unusual event counts. Recall measures the share of attackers detected. FPR measures the share of benign entities flagged.'}</p>
    </> : data && <p>{tr ? 'Ölçüm yok' : 'Benchmark unavailable'}</p>}
  </section>
}
