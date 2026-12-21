import { normalizeSeverity, SEVERITY_ORDER } from '../../design/severity'

type Finding = { severity?: string; created_at?: string }

function timestamp(value?: string) {
  const time = Date.parse(value ?? '')
  return Number.isFinite(time) ? time : -Infinity
}

export function prioritize<T extends Finding>(rows: T[]): T[] {
  return [...rows].sort((a, b) => {
    const severity = SEVERITY_ORDER.indexOf(normalizeSeverity(a.severity))
      - SEVERITY_ORDER.indexOf(normalizeSeverity(b.severity))
    return severity || timestamp(b.created_at) - timestamp(a.created_at) || 0
  })
}
