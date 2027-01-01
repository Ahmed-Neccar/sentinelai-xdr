import {localDate} from '../../format'
import type { Language } from '../../i18n'
import './Operations.css'

type Ingestion = {
  queued: number
  oldest_queued_at: string | null
  latest_event_at: string | null
  latest_ingested_at: string | null
}
export type Readiness = { status: string; database: boolean; redis: boolean | null; redis_configured?: boolean }
type Props = {
  language: Language
  data?: Ingestion
  generated?: string
  stale: boolean
  readiness: Readiness | null
}

export function duration(start?: string | null, end?: string | null, tr = false) {
  const ms = Date.parse(end ?? '') - Date.parse(start ?? '')
  if (!Number.isFinite(ms)) return '—'
  if (ms < 0) return tr ? 'Saat farkı' : 'Clock skew'
  const units = tr ? ['sn','dk','sa','gün'] : ['s','min','h','d']
  const i = ms < 60000 ? 0 : ms < 3600000 ? 1 : ms < 86400000 ? 2 : 3
  return new Intl.NumberFormat(tr?'tr':'en',{maximumFractionDigits:1}).format(ms/[1000,60000,3600000,86400000][i])+' '+units[i]
}

export function Operations({language,data,generated,stale,readiness}: Props) {
  const tr = language === 'tr'
  const t = (en:string, turkish:string) => tr ? turkish : en
  const ready = readiness?.status==='ready' && readiness.database===true
  function readinessLabel() {
    if (!readiness) return t('Service readiness has not been verified yet.','Hizmet durumu henüz doğrulanmadı.')
    if (!ready) return t('Unavailable','Ulaşılamıyor')
    if (readiness.redis_configured === false && readiness.redis === null) {
      return t('Redis not configured','Redis yapılandırılmadı')
    }
    if (readiness.redis === false) return t('Redis unavailable','Redis kullanılamıyor')
    if (readiness.redis === true && readiness.redis_configured !== false) return t('Ready','Hazır')
    return t('Service readiness partially verified. Redis status missing.','Hizmet durumu kısmen doğrulandı. Redis bilgisi eksik.')
  }
  const time = generated && Number.isFinite(Date.parse(generated)) ? localDate(generated, language) : '—'
  return <section className="panel operations" aria-labelledby="operations-heading">
    <h2 id="operations-heading">{t('Service and ingestion','Hizmet ve veri alımı')}</h2>
    {stale && <p role="alert">{t('Refresh failed. Check the last update time.','Yenileme başarısız. Son güncelleme zamanını kontrol edin.')}</p>}
    <dl>
      <div><dt>{t('Service readiness','Hizmet durumu')}</dt>
        <dd>{readinessLabel()}</dd>
        <small>{!readiness ? t('No readiness result available','Hazırlık sonucu henüz yok') : ready ? t('API and database responding','API ve veritabanı yanıt veriyor') : t('Readiness check failed','Hazırlık kontrolü başarısız')}</small></div>
      <div><dt>{t('Ingestion delay','Veri alım gecikmesi')}</dt>
        <dd>{duration(data?.latest_event_at,data?.latest_ingested_at,tr)}</dd>
        <small>{t('Newest event to receipt','En yeni olaydan alıma kadar')}</small></div>
      <div><dt>{t('Queued jobs','Bekleyen işler')}</dt>
        <dd>{data?.queued ?? '—'}</dd>
        <small>{t('Oldest wait','En uzun bekleme')} · {duration(data?.oldest_queued_at,generated,tr)}</small></div>
    </dl>
    <small>{t('Data updated','Veri güncellemesi')} · {time}</small>
  </section>
}
