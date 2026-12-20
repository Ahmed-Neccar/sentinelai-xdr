export type EventWindow = 'all' | '1h' | '24h' | '7d'

export function eventPath(host: string, range: EventWindow, now = Date.now()) {
  const params = new URLSearchParams({ page_size: '100' })
  if (host) params.set('host_id', host)
  if (range !== 'all') {
    const hours = { '1h': 1, '24h': 24, '7d': 168 }[range]
    params.set('from', new Date(now - hours * 3600000).toISOString())
    params.set('to', new Date(now).toISOString())
  }
  return '/events?' + params.toString()
}
