/** Read-only review of the findings already loaded in one case. No inference
 * across cases or by title. An event referenced twice is one observation. */
type Evidence = {
  id:string; host_id?:string | null; event_time?:string | null; event_type?:string | null
  src_ip?:string | null; dst_ip?:string | null; src_port?:string | number | null; dst_port?:string | number | null
}
export type Finding = {id:string; title:string; severity?:string; events?:Evidence[] | null}
const levels = ['critical','high','medium','low','info','informational']

function observation(event:Evidence) {
  return JSON.stringify([event.event_type,event.event_time,event.host_id,
    event.src_ip,event.src_port,event.dst_ip,event.dst_port])
}

export function caseReview(findings:Finding[] | null) {
  if (!findings) return {state:'incomplete'} as const
  if (!findings.length) return {state:'empty'} as const
  const seenFindings = new Set<string>()
  const references = new Map<string,{signature:string; sources:number[]}>()
  const facts = findings.map((item,index) => ({
    item, index, level:levels.indexOf(item.severity?.trim().toLowerCase() ?? ''), shared:0
  }))
  for (const {item,index} of facts) {
    if (!item.id.trim() || seenFindings.has(item.id) || !Array.isArray(item.events)) {
      return {state:'incomplete'} as const
    }
    seenFindings.add(item.id)
    for (const event of item.events) {
      if (!event.id.trim()) return {state:'incomplete'} as const
      const signature = observation(event)
      const existing = references.get(event.id)
      if (existing) {
        if (existing.signature !== signature || existing.sources[existing.sources.length-1] === index) {
          return {state:'conflict'} as const
        }
        existing.sources.push(index)
      } else references.set(event.id,{signature,sources:[index]})
    }
  }
  let shared = 0
  for (const {sources} of references.values()) {
    if (sources.length < 2) continue
    shared++
    for (const i of sources) facts[i].shared++
  }
  const withoutEvents = facts.filter(row => !row.item.events?.length).length
  const unknown = facts.filter(row => row.level < 0).length
  const first = facts.filter(row => row.level >= 0)
    .sort((a,b) => a.level-b.level || b.shared-a.shared || a.index-b.index)[0]
  // If the highest-severity finding is isolated, still surface a linked pair.
  const anchor = first?.shared ? first : facts.find(row => row.shared)
  const related = anchor?.item.events?.find(event => (references.get(event.id)?.sources.length ?? 0) > 1)
  const comparison = related && references.get(related.id)?.sources.find(i => i !== anchor?.index)
  const pair = anchor && related && comparison !== undefined
    ? {eventId:related.id, anchor, other:facts[comparison]} : null
  return {state:'ready', shared, withoutEvents, unknown, first, pair, total:references.size} as const
}
