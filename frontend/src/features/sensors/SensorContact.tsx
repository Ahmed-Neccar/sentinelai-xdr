import {localDate} from '../../format'
import type { Language } from '../../i18n'
import { SENSOR_CONTACT_MS, type SensorRow } from '../../services/sensors'

const labels = {
  en: { missing: 'No contact recorded', invalid: 'Contact time unavailable', stale: 'Signal delayed', current: 'Current', revoked: 'Access revoked' },
  tr: { missing: 'Bağlantı kaydı yok', invalid: 'Bağlantı zamanı bilinmiyor', stale: 'Sinyal gecikti', current: 'Güncel', revoked: 'Erişim iptal edildi' },
}

type Props = {
  sensor: Pick<SensorRow, 'last_seen_at' | 'status' | 'connection' | 'identity_verified'>
  language: Language
  now?: number
}

export function hasCurrentContact(sensor: Props['sensor'], now = Date.now()) {
  const age = now - Date.parse(sensor.last_seen_at ?? '')
  return sensor.status === 'active' && sensor.identity_verified !== false &&
    (sensor.connection === undefined || sensor.connection === 'online') && age >= 0 && age <= SENSOR_CONTACT_MS
}

export function SensorContact({ sensor, language, now = Date.now() }: Props) {
  const text = labels[language]
  const stamp = sensor.last_seen_at
  if (!stamp) return <span>{sensor.status === 'revoked' ? text.revoked : text.missing}</span>
  const time = Date.parse(stamp)
  if (!Number.isFinite(time) || time > now) return <span>{sensor.status === 'revoked' ? text.revoked : text.invalid}</span>
  const state = sensor.status === 'revoked' ? text.revoked
    : hasCurrentContact(sensor, now) ? text.current : text.stale
  return (
    <div style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
      <span>{state}</span>
      <small><time dateTime={stamp}>{localDate(time, language)}</time></small>
    </div>
  )
}
