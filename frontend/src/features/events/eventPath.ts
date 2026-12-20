export type EventWindow = 'all' | '1h' | '24h' | '7d'

export function eventPath(host: string, range: EventWindow, now = Date.now(), filters?: {query:string; severity:string; type:string}) {
  const params = new URLSearchParams({ page_size: '100' })
  if (filters?.query.trim()) params.set('q', filters.query.trim())
  if (filters?.severity) params.set('severity', filters.severity)
  if (filters?.type) params.set('event_type', filters.type)
  if (host) params.set('host_id', host)
  if (range !== 'all') {
    const hours = { '1h': 1, '24h': 24, '7d': 168 }[range]
    params.set('from', new Date(now - hours * 3600000).toISOString())
    params.set('to', new Date(now).toISOString())
  }
  return '/events?' + params.toString()
}
