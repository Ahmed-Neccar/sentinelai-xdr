import {act, cleanup, fireEvent, render, screen, within} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import AutomationCenter from './AutomationCenter'

afterEach(()=>{cleanup();vi.unstubAllGlobals()})

// This is a read-only ledger of already completed synthetic local actions.
// It deliberately does not import the production validator or existing test fixtures.
const actor='qa-reader-omega'
const products={
  simulate_host_isolation:'Lab EDR',simulate_account_disable:'Lab IAM',
  simulate_source_ip_block:'Lab Firewall',local_case:'Local',
  notification_draft:'Local',simulate_failure:'Fault'
}
const samples={'demo-1':['alert','lab-a',90],'demo-2':['case','lab-b',60],'demo-3':['alert','lab-a',30]}
const steps=[{action:'local_case',seconds:3,unavailable:false},
  {action:'notification_draft',seconds:7,unavailable:false}]
const timeline=[
  {...steps[0],offset_seconds:0,product:'Local',status:'simulated',effect:'open',compensation:'void'},
  {...steps[1],offset_seconds:3,product:'Local',status:'simulated',effect:'draft',compensation:'void'}
]
const when=(n:number)=>new Date(Date.now()-60000+n*1000).toISOString()
const audit=(action:string,at:number)=>({actor,action,at:when(at)})
const attempt=(action:string,status:string)=>({product:'Local',action,status})
function record(sample:string,version:number,terminal:'simulated'|'rolled_back'|'skipped'){
  const simulated={...audit('simulated',1),sample,attempts:[attempt('local_case','simulated'),
    attempt('notification_draft','simulated')]}
  if(terminal==='skipped')return {
    run:{status:terminal,duration_seconds:0,reasons:['trigger','scope'],timeline:[]},
    entries:[{...audit('skipped',1),sample,attempts:[]}]
  }
  const rolled=terminal==='rolled_back'
  const run={status:terminal,duration_seconds:10,reasons:[],timeline,
    artifacts:[{id:`triage-${version}-${sample}-0`,kind:'case',sample,state:rolled?'void':'open'},
      {id:`triage-${version}-${sample}-1`,kind:'draft',body:'Synthetic QA note',state:rolled?'void':'unsent'}],
    ...(rolled?{undo:['notification_draft','local_case']}: {})}
  return {run,entries:[simulated,...(rolled?[{...audit('rolled_back',2),sample,
    attempts:[attempt('void','rolled_back'),attempt('void','rolled_back')]}]:[])]}
}
function version(book:string,n:number,ledger:Record<string,ReturnType<typeof record>>){
  return {book,base:n-1,version:n,author:actor,source:'manual',requires_approval:false,
    cancelled_by:null,revoked_by:null,approved_by:null,expires:new Date(Date.now()+600000).toISOString(),
    trigger:'alert',scope:'lab-a',minimum:20,ttl_minutes:15,steps,
    runs:Object.fromEntries(Object.entries(ledger).map(([sample,{run}])=>[sample,run])),
    audit:[audit('proposed',0),...Object.values(ledger).flatMap(x=>x.entries)]}
}
function snapshots(missing:'demo-1'|'demo-3'){
  const old=version('triage',1,{'demo-3':record('demo-3',1,'simulated')})
  const other=version('containment',1,{})
  const newest=version('triage',2,{'demo-1':record('demo-1',2,'rolled_back'),
    'demo-2':record('demo-2',2,'skipped'),'demo-3':record('demo-3',2,'simulated')})
  const envelope=(versions:unknown[])=>({simulation_only:true,actor,write:true,approve:true,
    products,samples,versions})
  const bad={...newest,audit:newest.audit.filter(entry=>!('sample' in entry)||entry.sample!==missing)}
  return {baseline:envelope([old,other]),corrupt:envelope([old,other,bad]),
    full:envelope([old,other,newest]),empty:envelope([])}
}
const labels={
  en:{refresh:'Refresh',current:'Up to date',loading:'Loading…',
    stale:'Version history is out of date. Refresh the history before taking action.',
    invalid:'Invalid version history response.',propose:'Propose version',preview:'Preview',
    rollback:'Rolled back · 10 s',simulated:'Simulated · 10 s',skipped:'Skipped · 0 s',
    undo:'Undo order',audit:'Audit',empty:'No versions yet.'},
  tr:{refresh:'Yenile',current:'Güncel',loading:'Yükleniyor…',
    stale:'Sürüm geçmişi güncel değil. İşlem yapmadan önce geçmişi yenileyin.',
    invalid:'Geçersiz sürüm geçmişi yanıtı.',propose:'Sürüm öner',preview:'Önizle',
    rollback:'Geri alındı · 10 sn',simulated:'Simüle edildi · 10 sn',skipped:'Atlandı · 0 sn',
    undo:'Geri alma sırası',audit:'Denetim',empty:'Henüz sürüm yok.'}
} as const
function deferred(){
  let deliver!:(value:unknown)=>void
  const promise=new Promise<unknown>(resolve=>{deliver=resolve})
  return {promise,deliver}
}
for(const language of ['tr','en'] as const){
  for(const missing of ['demo-1','demo-3'] as const){
    it(language+' full history requires same-version evidence for '+missing,async()=>{
      const t=labels[language], data=snapshots(missing), delayed=deferred()
      const responses=[data.baseline,delayed.promise,data.full,data.empty]
      const calls:string[]=[]
      const network=vi.fn(()=>Promise.reject(Error('Network forbidden in synthetic fixture')))
      vi.stubGlobal('fetch',network)
      const request=vi.fn(async(path:string,init?:RequestInit)=>{
        const method=init?.method??'GET'
        calls.push(method+' '+path)
        if(method!=='GET'||path!=='/automation'||!responses.length)throw Error('Unexpected fixture request')
        return await responses.shift()
      })
      await act(async()=>{render(<AutomationCenter language={language} apiRequest={request}/>)})
      const status=()=>screen.getByRole('status').textContent
      const refresh=()=>screen.getByRole('button',{name:t.refresh})
      const titles=()=>Array.from(document.querySelectorAll('article h3'),h=>h.textContent?.split(' · ')[0])
      const writeControls=()=>Array.from(document.querySelectorAll('section.soar button'))
        .filter(el=>el!==refresh())
      const locked=()=>writeControls().length>0&&writeControls().every(el=>el.matches(':disabled'))
      const enabled=(name:string)=>!screen.getByRole('button',{name}).matches(':disabled')
      const oldTitles=['containment v1','triage v1']
      expect(status()).toBe(t.current)
      expect(titles()).toEqual(oldTitles)
      expect(enabled(t.propose)).toBe(true)
      expect(enabled(t.preview)).toBe(true)
      expect(screen.getByText(t.simulated)).toBeTruthy()
      await act(async()=>{fireEvent.click(refresh())})
      expect(status()).toBe(t.loading)
      expect(locked()).toBe(true)
      await act(async()=>{delayed.deliver(data.corrupt)})
      // Record the negative observation, but continue to exercise valid recovery and reset on both refs.
      const rejected={status:status(),alert:screen.queryByRole('alert')?.textContent??null,
        titles:titles(),locked:locked(),unconfirmedTerminal:!!screen.queryByText(t.rollback),
        oldSimulation:screen.queryAllByText(t.simulated).length>0}
      expect(refresh().matches(':disabled')).toBe(false)
      await act(async()=>{fireEvent.click(refresh())})
      expect(status()).toBe(t.current)
      expect(screen.queryByRole('alert')).toBeNull()
      expect(titles()).toEqual(['triage v2',...oldTitles])
      expect(enabled(t.propose)).toBe(true)
      expect(enabled(t.preview)).toBe(true)
      const latest=screen.getByRole('heading',{name:/triage v2/}).closest('article')!
      const terminal=within(latest).getByText(t.rollback).closest('details')!
      fireEvent.click(within(terminal).getByText(t.rollback))
      expect(terminal.textContent).toContain(t.undo+' · notification_draft → local_case')
      expect(terminal.textContent).toContain('case · triage-2-demo-1-0 · void')
      expect(terminal.textContent).toContain('draft · triage-2-demo-1-1 · void Synthetic QA note')
      expect(within(latest).getByText(t.skipped)).toBeTruthy()
      expect(within(latest).getByText(t.simulated)).toBeTruthy()
      const auditPanel=within(latest).getByText(t.audit).closest('details')!
      fireEvent.click(within(auditPanel).getByText(t.audit))
      for(const expected of ['simulated demo-1','rolled_back demo-1','skipped demo-2','simulated demo-3']){
        expect(auditPanel.textContent).toContain(expected)
      }
      expect(auditPanel.textContent).toContain('Local · void · rolled_back')
      await act(async()=>{fireEvent.click(refresh())})
      expect(status()).toBe(t.current)
      expect(titles()).toEqual([])
      expect(screen.getByText(t.empty)).toBeTruthy()
      expect(screen.queryByRole('alert')).toBeNull()
      expect(enabled(t.propose)).toBe(true)
      expect(enabled(t.preview)).toBe(true)
      expect(calls).toEqual(Array(4).fill('GET /automation'))
      expect(network).not.toHaveBeenCalled()
      expect(rejected).toEqual({status:t.stale,alert:t.invalid,titles:oldTitles,
        locked:true,unconfirmedTerminal:false,oldSimulation:true})
    })
  }
}
