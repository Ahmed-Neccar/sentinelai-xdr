// Test-only synthetic shapes matching backend/app/automation/__init__.py and adapters.py.
export const products = {
  simulate_host_isolation:'Lab EDR', simulate_account_disable:'Lab IAM',
  simulate_source_ip_block:'Lab Firewall', local_case:'Local', notification_draft:'Local',
  simulate_failure:'Fault'
}
export const samples = {
  'demo-1':['alert','lab-a',90], 'demo-2':['case','lab-b',60], 'demo-3':['alert','lab-a',30]
}
export type Action = keyof typeof products
export const step = (action:Action='simulate_host_isolation',seconds=30,unavailable=false) =>
  ({action,seconds,unavailable})
const effects:Record<Action,[string,string]> = {
  simulate_host_isolation:['isolate','release'], simulate_account_disable:['disable','enable'],
  simulate_source_ip_block:['block','unblock'], local_case:['open','void'],
  notification_draft:['draft','void'], simulate_failure:['','']
}
export const timelineStep = (action:Action='simulate_host_isolation',seconds=30,offset_seconds=0) =>
  ({...step(action,seconds),offset_seconds,product:products[action],status:'simulated',
    effect:effects[action][0],compensation:effects[action][1]})
export const simulated = (timeline=[timelineStep()]) =>
  ({status:'simulated',duration_seconds:timeline.reduce((sum,s)=>sum+s.seconds,0),reasons:[],timeline})
export const skipped = (reasons=['minimum']) =>
  ({status:'skipped',duration_seconds:0,reasons,timeline:[]})
export const failed = (action:Action='simulate_host_isolation', status='failed', timeline:ReturnType<typeof timelineStep>[] = []) =>
  ({status,duration_seconds:timeline.reduce((sum,s)=>sum+s.seconds,0),reasons:[],timeline,
    failure:{product:products[action],action,status},undo:[...timeline].reverse().map(s=>s.action)})
export const preview = (run:unknown=simulated()) =>
  ({'demo-1':run,'demo-2':skipped(['trigger','scope','minimum']),'demo-3':skipped()})
export const audit = (action='proposed',extra:Record<string,unknown>={}) =>
  ({actor:'analyst',at:'2026-01-01T00:00:00Z',action,...extra})
export const version = (overrides:Record<string,unknown>={}) => {
  const n=typeof overrides.version==='number'?overrides.version:1
  return {book:'triage',base:n-1,version:n,author:'analyst',approved_by:null,cancelled_by:null,
    revoked_by:null,requires_approval:true,source:'manual',expires:'2099-01-01T00:00:00Z',
    trigger:'alert',scope:'lab-a',minimum:70,ttl_minutes:15,steps:[step()],audit:[audit()],runs:{},...overrides}
}
export const center = (overrides:Record<string,unknown>={}) =>
  ({simulation_only:true,actor:'analyst',write:true,approve:false,products,samples,versions:[],...overrides})
