import { useEffect, useState } from 'react'
import { translate, type Language } from './i18n'

import {localDate} from './format'

type Health = {
  generated_at?:string
  sensors: { online: number; silent: { name: string; last_heartbeat_at: string }[] }
  connectors: {
    name: string
    provider: string
    status: string
    healthy: boolean
    enabled: boolean
    last_success_at: string | null
    last_error: string | null
  }[]
  notifications: { enabled_channels: number; pending: number; failed_24h: number }
}

const record=(value:unknown):value is Record<string,unknown> => !!value && typeof value==='object' && !Array.isArray(value)
const count=(value:unknown) => typeof value==='number' && Number.isSafeInteger(value) && value>=0
const timestamp=(value:unknown) => typeof value==='string' && Number.isFinite(Date.parse(value))
function validHealth(value:unknown):value is Health {
  if(!record(value) || (value.generated_at!=null && !timestamp(value.generated_at)) || !record(value.sensors) ||
      !count(value.sensors.online) || !Array.isArray(value.sensors.silent) || !value.sensors.silent.every(row=>
        record(row) && typeof row.name==='string' && timestamp(row.last_heartbeat_at)) || !Array.isArray(value.connectors) ||
      !value.connectors.every(row=>record(row) && typeof row.name==='string' && typeof row.provider==='string' && typeof row.status==='string' &&
        typeof row.healthy==='boolean' && typeof row.enabled==='boolean' && (row.last_success_at===null || timestamp(row.last_success_at)) &&
        (row.last_error===null || typeof row.last_error==='string')) || !record(value.notifications))return false
  return ['enabled_channels','pending','failed_24h'].every(key=>count((value.notifications as Record<string,unknown>)[key]))
}
const unverified=(c:Health['connectors'][number])=>c.enabled && !c.last_success_at && !['error','partial'].includes(c.status)

export default function SystemHealth({
  language,
  apiRequest,
}: {
  language: Language
  apiRequest: (path: string, init?: RequestInit) => Promise<any>
}) {
  const t = (value: string) => translate(value, language)
  const [data, setData] = useState<Health | null>(null)
  const [failure, setFailure] = useState<'refresh' | 'older' | 'undated' | null>(null)
  const failed = failure !== null

  useEffect(() => {
    let latest = 0
    let acceptedTime = -Infinity
    async function load() {
      const id = ++latest
      try {
        const snapshot:unknown = await apiRequest('/system/health')
        if (id !== latest) return
        if (!validHealth(snapshot)) throw Error('Invalid health snapshot')
        const snapshotTime = snapshot.generated_at ? Date.parse(snapshot.generated_at) : null
        if (snapshotTime === null && Number.isFinite(acceptedTime)) {
          setFailure('undated')
          return
        }
        if (snapshotTime !== null && snapshotTime < acceptedTime) {
          setFailure('older')
          return
        }
        if (snapshotTime !== null) acceptedTime = snapshotTime
        setData(snapshot)
        setFailure(null)
      } catch {
        if (id === latest) setFailure('refresh')
      }
    }

    void load()
    const timer = window.setInterval(load, 30000)
    return () => {
      latest++
      window.clearInterval(timer)
    }
  }, [apiRequest])

  const tr=language==='tr'
  const age=(value:string|null)=>{
    if(!value||!data?.generated_at)return ''
    const elapsed=Date.parse(data.generated_at)-Date.parse(value)
    if(!Number.isFinite(elapsed)||elapsed<0)return ''
    const minutes=Math.floor(elapsed/60000)
    return ' · '+localDate(value,language)+' ('+(minutes<1?'<1':minutes.toLocaleString(tr?'tr-TR':'en-US'))+(tr?' dk':' min')+')'
  }
  const problems = data && (
    data.sensors.silent.length +
    data.connectors.filter((c) => c.enabled && !unverified(c) && (!c.healthy || ['error','partial'].includes(c.status))).length +
    (data.notifications.failed_24h > 0 ? 1 : 0)
  )
  const awaiting=data?.connectors.filter(unverified).length??0
  const noActive=!!data && !data.sensors.online && !data.sensors.silent.length &&
    !data.connectors.some(c=>c.enabled) && !data.notifications.enabled_channels && !data.notifications.pending && !data.notifications.failed_24h
  const channelOnly=!!data&&!data.sensors.online&&!data.sensors.silent.length&&!data.connectors.some(c=>c.enabled)&&data.notifications.enabled_channels>0
  const statusText=problems ? `${problems} ${t('problems need attention')}` : awaiting
    ? (tr?'Bazı bağlantılar henüz doğrulanmadı.':'Some connectors are not yet verified.') : channelOnly
    ? (tr?'Bildirim kanalı etkin. Aktif raporlama kaynağı doğrulanmadı.':'Notification channel enabled. No active reporting source verified.') : noActive
      ? (tr?'Bu anlık görüntüde etkin raporlama kaynağı yok.':'No active reporting sources in this snapshot.') : !data?.generated_at ? (tr?'Son raporda sorun görünmüyor. Ölçüm zamanı bilinmiyor.':'No issues reported in the last snapshot. Measurement time unknown.') : t('Everything reports normally.')
  return (
    <section className="panel overview-health">
      <div className="panel-head">
        <div>
          <h2>{t('System health')}</h2>
          {data?.generated_at&&<small>{tr?'Durum zamanı':'Snapshot time'} · {localDate(data.generated_at,language)}</small>}
          <p role="status">
            {failure === 'undated'
              ? (tr?'Sağlık raporu zamanı eksik. Son doğrulanmış rapor gösteriliyor.':'Health snapshot time missing. Showing the last verified snapshot.')
              : failure === 'older'
              ? (tr?'Daha eski bir sağlık raporu alındı. Güncel durum doğrulanamadı.':'An older health snapshot was received. Current status could not be verified.')
              : failed
              ? data
                ? t('Refresh failed. Showing the last known status.')
                : t('System health is unavailable. Retrying automatically.')
              : !data
                ? t('Loading system health…')
                : statusText}
          </p>
        </div>
      </div>
      {data && (
        <div className="overview-list">
          <article className="overview-row">
            <span className={`overview-mark ${data.sensors.silent.length ? 'high' : 'low'}`} />
            <div className="overview-row-copy">
              <b>{t('Sensors')}</b>
              <small>
                {data.sensors.online} {t('sensors reporting')}
                {data.sensors.silent.map((s) => ` · ${s.name}: ${t('no heartbeat')}${age(s.last_heartbeat_at)}`).join('')}
              </small>
            </div>
          </article>
          {data.connectors.map((c) => (
            <article className="overview-row" key={c.name}>
              <span className={`overview-mark ${c.enabled && (!c.healthy || unverified(c) || ['error','partial'].includes(c.status)) ? 'high' : 'low'}`} />
              <div className="overview-row-copy">
                <b>{c.name}</b>
                <small>
                  {!c.enabled ? t('Paused') : unverified(c) ? (tr?'İlk başarılı yoklama doğrulanmadı.':'No successful poll verified.') : c.status==='partial' ? (tr?'Kısmi sonuç, inceleme gerekli.':'Partial result; review needed.') : c.healthy && c.status!=='error' ? (failed || !data.generated_at ? (tr?'Son bilinen durum normaldi. Güncellik doğrulanamadı.':'Last known status was normal. Current status unverified.') : t('Polling normally')) : t('Failing')}
                  {c.last_success_at && age(c.last_success_at) && <span> · {tr?'Son başarı':'Last success'}{age(c.last_success_at)}</span>}
                  {c.last_error ? ` · ${c.last_error}` : ''}
                </small>
              </div>
            </article>
          ))}
          <article className="overview-row">
            <span className={`overview-mark ${data.notifications.failed_24h ? 'high' : 'low'}`} />
            <div className="overview-row-copy">
              <b>{t('Notifications')}</b>
              {data.notifications.pending>0&&<small>{tr?'Son 24 saatte kuyruğa girip bekleyen iletiler var.':'Messages queued in the last 24 hours are still pending.'}</small>}
              <small>
                {data.notifications.enabled_channels} {t('channels enabled')} · {data.notifications.pending}{' '}
                {t('waiting')} · {data.notifications.failed_24h} {t('failed in 24 hours')}
              </small>
            </div>
          </article>
        </div>
      )}
    </section>
  )
}
