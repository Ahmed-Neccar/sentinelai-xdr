/** Validate the JSON fields actually read by case and finding panels.
 * null means unavailable. An empty array is a confirmed empty collection.
 */
type Row = Record<string, any>
const record = (v: unknown): v is Row => !!v && typeof v === 'object' && !Array.isArray(v)
const text = (v: unknown) => v == null || typeof v === 'string'
const named = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0
const fields = (row: Row, keys: string[]) => keys.every(key => text(row[key]))

function rows<T extends Row>(value: unknown, valid: (row: Row) => row is T): T[] | null
function rows(value: unknown, valid: (row: Row) => boolean): Row[] | null
function rows(value: unknown, valid: (row: Row) => boolean): Row[] | null {
  if (!Array.isArray(value)) return null
  const ids = new Set<string>()
  for (const row of value) {
    if (!record(row) || !named(row.id) || !valid(row)) return null
    const key = row.id.trim().toLowerCase()
    if (ids.has(key)) return null
    ids.add(key)
  }
  return value
}

function eventFields(row: Row) {
  return fields(row, ['event_type','event_time','host_id','src_ip','dst_ip']) &&
    ['src_port','dst_port'].every(key => text(row[key]) || typeof row[key] === 'number')
}

export function validCaseHeader(value: unknown, id: string): boolean {
  return record(value) && value.id === id && named(value.title) && named(value.severity) &&
    named(value.status) && named(value.priority) &&
    fields(value, ['assigned_to', 'correlation_reason', 'updated_at'])
}

export function caseLists(data: Row | null) {
  const comments = rows(data?.comments, row => named(row.body) && text(row.created_at))
  const history = rows(data?.history, row => named(row.to_status) &&
    fields(row, ['from_status','created_at']))
  const findings = rows(data?.detections, (row): row is Row & {id: string; title: string} =>
    named(row.title) && named(row.severity) &&
    fields(row, ['rule_id','summary','created_at']) &&
    (row.events == null || rows(row.events, eventFields) !== null))
  // The same event may be evidence for multiple findings. Keep each link.
  const incomplete = findings?.some(row => row.events == null) ?? false
  return { comments, history, findings, incomplete }
}

export function validFinding(value: unknown, id: string): boolean {
  if (!record(value) || value.id !== id || !named(value.title) || !named(value.severity) ||
      !fields(value, ['summary','status','created_at','rule_id','model_version','detector_kind',
        'score_kind','attribution_note']) ||
      (value.score != null && !Number.isFinite(value.score))) return false

  const events = rows(value.evidence_events, event => eventFields(event) && named(event.event_type) &&
    (event.attributes == null || (record(event.attributes) && text(event.attributes.username))))
  if (!events) return false
  if (value.linked_events != null) {
    if (!Array.isArray(value.linked_events) || !value.linked_events.every(named)) return false
    const linked = new Set(value.linked_events)
    // Retention may remove event details. Never display an unrelated event.
    if (linked.size !== value.linked_events.length || events.some(event => !linked.has(event.id))) return false
  }
  if (value.related_cases != null && !rows(value.related_cases, item => named(item.title) &&
      fields(item, ['priority','status','severity']))) return false
  if (value.mitre != null && (!Array.isArray(value.mitre) || !value.mitre.every((item: unknown) =>
    typeof item === 'string' || (record(item) && fields(item,
      ['technique_id','tactic','technique','name','id','justification']))))) return false
  return value.evidence == null || record(value.evidence)
}
