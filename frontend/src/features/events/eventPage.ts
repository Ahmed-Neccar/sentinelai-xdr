// The /events endpoint returns Page[dict], always requesting page 1, size 100.
// Never publish an incomplete or malformed HTTP 200 as a confirmed snapshot.
const record = (value:unknown): value is Record<string,unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
const text = (value:unknown): value is string => typeof value === 'string' && value.trim().length > 0
const nullableText = (value:unknown) => value == null || typeof value === 'string'

export function isEventPage(value:unknown): value is {items:Record<string,unknown>[],total:number} {
  if (!record(value) || !Array.isArray(value.items) || value.items.length > 100
    || value.page !== 1 || value.page_size !== 100
    || typeof value.total !== 'number' || !Number.isSafeInteger(value.total)
    || value.total < value.items.length) return false
  return value.items.every(row => record(row)
    && text(row.id) && text(row.event_time) && Number.isFinite(Date.parse(row.event_time))
    && text(row.event_type) && text(row.severity)
    && ['host_id','src_ip','dst_ip','source_name','source_type'].every(key => nullableText(row[key])))
}
