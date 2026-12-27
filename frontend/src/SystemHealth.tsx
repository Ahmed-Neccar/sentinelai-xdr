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

export default function SystemHealth({
  language,
  apiRequest,
}: {
  language: Language
  apiRequest: (path: string, init?: RequestInit) => Promise<any>
}) {
  const t = (value: string) => translate(value, language)
  const [data, setData] = useState<Health | null>(null)
  const [failed, setFailed] = useState(false)

  useEffect(() => {
    let latest = 0
    async function load() {
      const id = ++latest
      try {
        const snapshot = await apiRequest('/system/health')
        if (id !== latest) return
        setData(snapshot)
        setFailed(false)
      } catch {
        if (id === latest) setFailed(true)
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
    data.connectors.filter((c) => c.enabled && !c.healthy).length +
    (data.notifications.failed_24h > 0 ? 1 : 0)
  )
  return (
    <section className="panel overview-health">
      <div className="panel-head">
        <div>
          <h2>{t('System health')}</h2>
          {data?.generated_at&&<small>{tr?'Durum zamanı':'Snapshot time'} · {localDate(data.generated_at,language)}</small>}
          <p role="status">
            {failed
              ? data
                ? t('Refresh failed. Showing the last known status.')
                : t('System health is unavailable. Retrying automatically.')
              : !data
                ? t('Loading system health…')
                : problems ? `${problems} ${t('problems need attention')}` : t('Everything reports normally.')}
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
              <span className={`overview-mark ${c.enabled && !c.healthy ? 'high' : 'low'}`} />
              <div className="overview-row-copy">
                <b>{c.name}</b>
                <small>
                  {c.enabled ? (c.healthy ? t('Polling normally') : t('Failing')) : t('Paused')}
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
