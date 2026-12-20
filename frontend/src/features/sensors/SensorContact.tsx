import type { Language } from '../../i18n'
import { SENSOR_ONLINE_MS, type SensorRow } from '../../services/sensors'

const labels = {
  en: { missing: 'No contact recorded', invalid: 'Contact time unavailable', stale: 'Signal delayed', current: 'Current', revoked: 'Access revoked' },
  tr: { missing: 'Bağlantı kaydı yok', invalid: 'Bağlantı zamanı bilinmiyor', stale: 'Sinyal gecikti', current: 'Güncel', revoked: 'Erişim iptal edildi' },
}

type Props = {
  sensor: Pick<SensorRow, 'last_seen_at' | 'status'>
  language: Language
  now?: number
}

export function SensorContact({ sensor, language, now = Date.now() }: Props) {
  const text = labels[language]
  const stamp = sensor.last_seen_at
  if (!stamp) return <span>{text.missing}</span>
  const time = Date.parse(stamp)
  if (!Number.isFinite(time) || time > now) return <span>{text.invalid}</span>
  const state = sensor.status === 'revoked' ? text.revoked
    : now - time > SENSOR_ONLINE_MS ? text.stale : text.current
  return (
    <div style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
      <span>{state}</span>
      <small><time dateTime={stamp}>{new Date(time).toLocaleString(language)}</time></small>
    </div>
  )
}
