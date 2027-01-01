// The development sandbox's JSON boundary (backend/app/automation/__init__.py).
// Reject an entire malformed snapshot: never repair missing history or evidence to []/{}.
export const actions = ['simulate_host_isolation', 'simulate_account_disable', 'simulate_source_ip_block',
  'local_case', 'notification_draft', 'simulate_failure'] as const
const sampleIds = ['demo-1','demo-2','demo-3'] as const
const books = ['triage','containment'] as const
const triggers = ['alert','case'] as const
const scopes = ['lab-a','lab-b'] as const
const runStatuses = ['skipped','simulated','timeout','failed','rolled_back'] as const
const reasonKeys = ['trigger','scope','minimum'] as const
const attemptStatuses = ['simulated','timeout','failed','rolled_back'] as const

export type Step = { action: string; seconds: number; unavailable?: boolean }
type Attempt = { product:string; action:string; status:string }
type Run = {
  status:string; duration_seconds:number; reasons:(typeof reasonKeys[number])[]
  timeline:(Step & {offset_seconds:number; product:string; status:string; effect:string; compensation:string})[]
  undo?:string[]; artifacts?:{id:string;state:string;body?:string;kind:string;sample?:string}[]
  failure?:Attempt
}
export type Version = {
  book:string; base:number; version:number; author:string; approved_by:string|null
  source:string; requires_approval:boolean; cancelled_by:string|null; revoked_by:string|null
  expires:string; trigger:string; scope:string; minimum:number; ttl_minutes:number; steps:Step[]
  audit:{actor:string;at:string;action:string;sample?:string;attempts?:Attempt[]}[]
  runs:Record<string,Run>
}
export type Center = {
  simulation_only:true; products:Record<string,string>; actor:string; write:boolean; approve:boolean
  versions:Version[]; samples:Record<string,[string,string,number]>
}

const object = (v:unknown):v is Record<string,unknown> => v!==null && typeof v==='object' && !Array.isArray(v)
const text = (v:unknown):v is string => typeof v==='string' && v.trim().length>0
const member = <T extends string>(v:unknown, values:readonly T[]):v is T =>
  typeof v==='string' && (values as readonly string[]).includes(v)
const integer = (v:unknown,min:number,max=Number.MAX_SAFE_INTEGER):v is number =>
  typeof v==='number' && Number.isSafeInteger(v) && v>=min && v<=max
const nullableActor = (v:unknown) => v===null || text(v)
const date = (v:unknown) => text(v) && /^\d{4}-\d{2}-\d{2}T/.test(v) && Number.isFinite(Date.parse(v))
const hasExactKeys = (v:Record<string,unknown>,keys:readonly string[]) =>
  Object.keys(v).length===keys.length && keys.every(k=>Object.prototype.hasOwnProperty.call(v,k))
const isStep = (v:unknown):v is Step =>
  object(v) && member(v.action,actions) && integer(v.seconds,1,300) && typeof v.unavailable==='boolean'
const isAttempt = (v:unknown):v is Attempt =>
  object(v) && text(v.product) && text(v.action) && member(v.status,attemptStatuses)
const isTimelineStep = (v:unknown):v is Run['timeline'][number] =>
  object(v) && integer(v.offset_seconds,0,2400) && text(v.product) &&
  v.status==='simulated' && text(v.effect) && text(v.compensation) && isStep(v)

function isArtifact(v:unknown,sample:string,rolledBack:boolean):v is NonNullable<Run['artifacts']>[number] {
  return object(v) && text(v.id) && member(v.kind,['case','draft']) &&
    v.state===(rolledBack?'void':v.kind==='case'?'open':'unsent') &&
    // The backend puts sample on cases; notification drafts have a body and omit it.
    (v.kind==='draft'?text(v.body)&&(v.sample===undefined||v.sample===sample)
      :v.sample===sample&&v.body===undefined)
}

function isRun(v:unknown,sample:string,preview=false):v is Run {
  if (!object(v) || !member(v.status,runStatuses) || !integer(v.duration_seconds,0,2400) ||
    !Array.isArray(v.reasons) || !v.reasons.every(r=>member(r,reasonKeys)) ||
    new Set(v.reasons).size!==v.reasons.length || !Array.isArray(v.timeline) ||
    v.timeline.length>8 || !v.timeline.every(isTimelineStep)) return false
  let duration=0
  for(const s of v.timeline){
    if(s.offset_seconds!==duration)return false
    duration+=s.seconds
  }
  if(duration!==v.duration_seconds)return false
  const rolledBack=v.status==='rolled_back'
  const fault=v.status==='failed'||v.status==='timeout'
  if(v.status==='skipped' ? !v.reasons.length||duration!==0 : v.reasons.length!==0)return false
  if((v.status==='simulated'||rolledBack)&&!v.timeline.length)return false
  if(fault ? !isAttempt(v.failure)||v.failure.status!==v.status||!member(v.failure.action,actions)
    : v.failure!==undefined)return false
  if(fault||rolledBack){
    const reversed=[...v.timeline].reverse().map(s=>s.action)
    if(!Array.isArray(v.undo)||v.undo.length!==reversed.length||!v.undo.every((a,i)=>a===reversed[i]))return false
  }else if(v.undo!==undefined)return false
  if(preview&&(rolledBack||v.artifacts!==undefined))return false
  if(v.artifacts!==undefined){
    if((v.status!=='simulated'&&!rolledBack)||!Array.isArray(v.artifacts)||
      !v.artifacts.every(a=>isArtifact(a,sample,rolledBack))||new Set(v.artifacts.map(a=>a.id)).size!==v.artifacts.length)return false
  }else if(rolledBack)return false
  return true
}

function isAudit(v:unknown):v is Version['audit'][number] {
  if(!object(v)||!text(v.actor)||!date(v.at)||!member(v.action,
    ['proposed','approved','cancelled','revoked',...runStatuses]))return false
  const runAction=member(v.action,runStatuses)
  return runAction
    ? member(v.sample,sampleIds)&&Array.isArray(v.attempts)&&v.attempts.every(isAttempt)
    : v.sample===undefined&&v.attempts===undefined
}

function isVersion(v:unknown):v is Version {
  if(!object(v)||!member(v.book,books)||!integer(v.base,0)||!integer(v.version,1)||
    v.version!==v.base+1||!text(v.author)||!nullableActor(v.approved_by)||
    !nullableActor(v.cancelled_by)||!nullableActor(v.revoked_by)||!date(v.expires)||
    !member(v.source,['manual','ai','ml'])||!member(v.trigger,triggers)||!member(v.scope,scopes)||
    !integer(v.minimum,0,100)||!integer(v.ttl_minutes,1,60)||!Array.isArray(v.steps)||
    v.steps.length<1||v.steps.length>8||!v.steps.every(isStep)||
    typeof v.requires_approval!=='boolean'||
    v.requires_approval!==v.steps.some(s=>s.action!=='local_case'&&s.action!=='notification_draft')||
    (v.approved_by!==null&&(!v.requires_approval||v.approved_by===v.author))||
    (v.revoked_by!==null&&v.approved_by===null)||
    !Array.isArray(v.audit)||!v.audit.length||!v.audit.every(isAudit)||!object(v.runs))return false
  const runs=v.runs
  if(!Object.entries(runs).every(([sample,run])=>member(sample,sampleIds)&&isRun(run,sample)))return false
  // A rollback supersedes the simulation for that sample, not for other samples.
  const last=new Map<string,string>()
  for(const entry of v.audit)if(entry.sample)last.set(entry.sample,entry.action)
  // GET /automation returns all stored runs and audit entries for this version.
  // Preview and individual operation receipts are validated separately.
  if(!hasExactKeys(runs,[...last.keys()]))return false
  for(const [sample,action] of last){
    const run=runs[sample]
    if(!object(run)||run.status!==action)return false
  }
  return true
}

export function isCenter(v:unknown):v is Center {
  if(!object(v)||v.simulation_only!==true||!text(v.actor)||typeof v.write!=='boolean'||
    typeof v.approve!=='boolean'||(v.approve&&!v.write)||!object(v.products)||
    !hasExactKeys(v.products,actions)||!Object.values(v.products).every(text)||!object(v.samples)||
    !hasExactKeys(v.samples,sampleIds)||!Object.values(v.samples).every(s=>
      Array.isArray(s)&&s.length===3&&member(s[0],triggers)&&member(s[1],scopes)&&integer(s[2],0,100))||
    !Array.isArray(v.versions)||v.versions.length>100||!v.versions.every(isVersion))return false
  // latest() uses insertion order; duplicate/reversed versions cannot safely drive writes.
  const latest:Record<string,number>={}
  for(const row of v.versions){
    if(row.version<=(latest[row.book]??0))return false
    latest[row.book]=row.version
  }
  return true
}

// A resolved HTTP response alone is not proof that a mutation was recorded.
export function isAcknowledged(path:string,payload:object,result:unknown):boolean {
  if(!object(result)||!object(payload))return false
  if(path==='')return integer(payload.base,0)&&integer(result.version,1)&&result.version===payload.base+1
  const action=path.split('/').pop()
  if(action==='approve')return result.status==='approved'
  if(action==='cancel')return result.status==='cancelled'
  if(action==='revoke')return result.status==='revoked'
  if(action==='simulate'||action==='rollback'){
    return member(payload.sample,sampleIds)&&isRun(result,payload.sample)&&
      (action==='simulate'||result.status==='rolled_back')
  }
  return false
}

// Expected successful receipts from backend/app/automation/adapters.py.
// A simulated failure never has a successful receipt.
const effects = {
  simulate_host_isolation: ['isolate', 'release'],
  simulate_account_disable: ['disable', 'enable'],
  simulate_source_ip_block: ['block', 'unblock'],
  local_case: ['open', 'void'],
  notification_draft: ['draft', 'void']
} as const

type DraftStep = Step & { action: typeof actions[number] }
function isDraftStep(value: unknown): value is DraftStep {
  // Only the submitted draft may omit unavailable. The server supplies false.
  return object(value) && isStep({unavailable: false, ...value})
}

// A skipped sample or the first failure hides later steps. Check only observable outcomes.
function matchesSteps(run: Run, steps: DraftStep[], budget: number, products: Center['products']) {
  let elapsed = 0
  for (const [i, step] of steps.entries()) {
    elapsed += step.seconds
    const product = products[step.action]
    if (elapsed > budget || step.unavailable || step.action === 'simulate_failure') {
      return run.status === (elapsed > budget ? 'timeout' : 'failed') &&
        run.timeline.length === i && run.failure?.action === step.action && run.failure.product === product
    }
    const actual = run.timeline[i]
    const [effect, compensation] = effects[step.action]
    if (!actual || actual.unavailable || actual.action !== step.action ||
        actual.seconds !== step.seconds || actual.product !== product ||
        actual.effect !== effect || actual.compensation !== compensation) return false
  }
  return run.status === 'simulated' && run.timeline.length === steps.length
}

export function isPreview(value: unknown, draft: unknown, center: Center | undefined): value is Version['runs'] {
  if (!center || !object(value) || !hasExactKeys(value, sampleIds) || !object(draft) ||
      !member(draft.trigger, triggers) || !member(draft.scope, scopes) ||
      !integer(draft.minimum, 0, 100) || !integer(draft.ttl_minutes, 1, 60) ||
      !Array.isArray(draft.steps) || !integer(draft.steps.length, 1, 8) ||
      !draft.steps.every(isDraftStep)) return false

  for (const id of sampleIds) {
    const run = value[id]
    if (!isRun(run, id, true)) return false
    const [trigger, scope, score] = center.samples[id]
    const misses = {trigger: trigger !== draft.trigger, scope: scope !== draft.scope, minimum: score < draft.minimum}
    if (reasonKeys.some(key => misses[key] !== run.reasons.includes(key))) return false
    if (run.status !== 'skipped' && !matchesSteps(run, draft.steps, draft.ttl_minutes * 60, center.products)) return false
  }
  return true
}

export function previewTotals(runs: Version['runs']) {
  const totals = {simulated: 0, skipped: 0, failed: 0, timeout: 0}
  for (const {status} of Object.values(runs)) {
    if (status === 'simulated' || status === 'skipped' || status === 'failed' || status === 'timeout') totals[status]++
    else throw Error('Unexpected preview outcome')
  }
  return totals
}
