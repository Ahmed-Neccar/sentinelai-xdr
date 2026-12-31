import {RecoveryJobs} from './RecoveryJobs'
import { PanelLeft } from 'lucide-react'
import { AlarmBell, AlarmContext, useAlarmFeed } from './features/overview/Alarms'
import { ErrorToast } from './design/ErrorToast'
import { WorkspaceNav } from './design/WorkspaceNav'
import { WorkspaceMain } from './design/WorkspaceMain'
import Assistant from './assistant/Assistant'
import MlStatus from './ml/MlStatus'
import AutomationCenter from './automation/AutomationCenter'
import { Bot, ChartLine, Workflow } from 'lucide-react'
import {useDisplay} from './display'
import Investigation,{InvestigationSession} from './features/events/Investigation'
import DeliveryPolicy, {BulkPolicy,type ManagedSensor} from './DeliveryPolicy'
import LicensePanel from './LicensePanel'
import CommandPalette from './components/ui/CommandPalette'
import {Help} from './Help'
import {AccountLab,safeCell} from './AccountLab'
import {ManagementLab} from './ManagementLab'
import {localDate} from './format'
import {Board} from './Operations'
import {Explore,Timeline} from './Explore'
import {useFeed,uniqueEvents} from './Feed'
import { PagedRows } from './components/ui/PagedRows'
import { EvidenceSummary } from './features/cases/EvidenceSummary'
import { RulePreview, type Rule } from './features/detections/RulePreview'
import { prioritize } from './features/detections/priority'
import EventViews from './features/events/EventViews'
import {isEventPage} from './features/events/eventPage'
import { eventPath, type EventWindow } from './features/events/eventPath'
import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Activity, AlertTriangle, ArrowDownToLine, Bell, BookOpen, BriefcaseBusiness, Check, Cloud, FileUp, Fingerprint, LayoutDashboard, LogOut, Network, Play, RefreshCw, Search, Server, Settings, Shield, ShieldAlert, Square, Upload, Users as UsersIcon, X } from 'lucide-react'
import { translate, type Language, type Theme } from './i18n'
import CloudConnectors from './CloudConnectors'
import Notifications from './Notifications'
import Users from './Users'
import SignInSecurity from './SignInSecurity'
import ChangePassword from './ChangePassword'
import Sessions from './Sessions'
import AuditIntegrity from './AuditIntegrity'
import AuditSinks from './features/audit/AuditSinks'
import { IDLE_MINUTES, useIdleLogout } from './useIdleLogout'
import { startAutoTranslate } from './autoTranslate'
import BentoOverview from './features/overview/BentoOverview'
import ForensicDrawer from './features/detections/ForensicDrawer'
import ResponseLifecycle, { OfflineLock, SimulationEnd } from './features/cases/ResponseLifecycle'
import { EnrollModal, RevokeDialog } from './features/sensors/SensorDialogs'
import Pulse from './components/viz/Pulse'
import Drawer from './components/ui/Drawer'
import { SensorContact, hasCurrentContact } from './features/sensors/SensorContact'
import type { SensorRow } from './services/sensors'
import { sectionFromHash, hashForSection, detectionIdFromHash, hashForDetection } from './app/router'
import { API, api, download, endSession, getAccessToken, sensorControl, setAccessToken, setHttpLanguage, setSessionLostHandler } from './services/http'
import PendingApprovals from './PendingApprovals'

// Response actions a sensor really applies; everything else is a simulation.
const EXECUTED_ACTIONS:Record<string,{label:string;capability:string;min:number;max:number;def:number;target:string}>={block_source_ip:{label:'Real IP block (Windows Firewall)',capability:'response.block_ip',min:5,max:1440,def:60,target:'IP address to block'},isolate_host:{label:'Real host isolation (cuts the sensor computer off the network)',capability:'response.isolate_host',min:5,max:240,def:30,target:''},disable_local_account:{label:'Real local account disable (Windows account on the sensor computer)',capability:'response.disable_account',min:5,max:1440,def:60,target:'Local Windows account name'}}
type User = { id:string; organization_id:string; email:string; full_name:string; roles:string[]; is_active:boolean; auth_methods?:string[] }
type AuthenticatedResponse = { access_token:string; user:User; recovery_codes?:string[]|null }
type MFAChallengeResponse = { mfa_required:true; mfa_setup_required:boolean; challenge_token:string }
type MFAStatus = { enabled:boolean; required_for_organization:boolean; recovery_codes_remaining:number }
type Row = Record<string, any>
type Page<T> = { items:T[]; page:number; page_size:number; total:number }
type Section = import('./app/router').SectionName
let uiLanguage:Language='en';const t=(text:string)=>translate(text,uiLanguage)
function OIDCButton({organizationSlug,onResult,onError}:{organizationSlug:string;onResult:(value:any)=>void;onError:(message:string)=>void}){const[enabled,setEnabled]=useState(false),[ssoOrigin,setSsoOrigin]=useState('');useEffect(()=>{let active=true;api<{enabled:boolean;origin?:string}>('/auth/oidc/status').then(value=>{if(active){setEnabled(value.enabled);setSsoOrigin(value.origin||'')}}).catch(()=>{});return()=>{active=false}},[]);if(!enabled)return null;
 // SSO only works from the address registered with the identity provider: the sign-in cookie and the result message are both tied to that origin.
 if(ssoOrigin&&ssoOrigin!==window.location.origin)return <button type="button" className="secondary wide" onClick={()=>{window.location.href=ssoOrigin}}>{t('Open')} {ssoOrigin.replace(/^https:\/\//,'')} {t('to use company SSO')}</button>
 function start(){if(!organizationSlug.trim()){onError('Enter your organization before using single sign-on.');return}const popup=window.open(`${API}/auth/oidc/start?organization_slug=${encodeURIComponent(organizationSlug)}`,'sentinelai-sso','popup,width=520,height=720');if(!popup){onError('Allow the sign-in window to open, then try again.');return}onError('');const listener=(event:MessageEvent)=>{if(event.origin!==window.location.origin||event.source!==popup)return;window.removeEventListener('message',listener);popup.close();if(event.data?.type==='sentinelai-sso-error'){onError(event.data.message||'Company SSO could not be completed.');return}if(event.data?.type!=='sentinelai-sso-result')return;onResult(event.data)};window.addEventListener('message',listener)}return <button type="button" className="secondary wide" onClick={start}>{t('Continue with company SSO')}</button>}
const nav:{label:Section;icon:any}[]=[{label:'Overview',icon:LayoutDashboard},{label:'Detections',icon:ShieldAlert},{label:'Cases',icon:BriefcaseBusiness},{label:'Events',icon:Activity},{label:'AI assistant',icon:Bot},{label:'ML status',icon:ChartLine},{label:'Automation',icon:Workflow},{label:'Hosts',icon:Server},{label:'Network discovery',icon:Network},{label:'Sensors',icon:Activity},{label:'Ingestion',icon:FileUp},{label:'Cloud connectors',icon:Cloud},{label:'Notifications',icon:Bell},{label:'Users',icon:UsersIcon},{label:'Rules',icon:BookOpen},{label:'Audit',icon:Fingerprint}]
const cls=(s='')=>`severity ${s.toLowerCase()}`;const date=(v?:string)=>v?localDate(v,uiLanguage):'—';const telemetryRecent=(v?:string)=>{if(!v)return false;const age=Date.now()-new Date(v).getTime();return age>=-60000&&age<=120000};const eventLabel=(type?:string)=>({ 'net.conn':'Network connection','auth.success':'Successful sign-in','auth.failure':'Failed sign-in','process.start':'Program started','dns.query':'DNS query','windows.remote_logon':'Remote Desktop sign-in','cloud.aws.cloudtrail':'AWS CloudTrail activity','cloud.azure.activity':'Azure activity','microsoft.entra.signin':'Microsoft Entra sign-in' } as Record<string,string>)[type||'']||(type?type.replace(/[._]/g,' ').replace(/\b\w/g,c=>c.toUpperCase()):'Security event');const eventTypeSummary=(types:Record<string,number>={})=>Object.entries(types).map(([type,count])=>`${eventLabel(type)} (${count})`).join(', ')||'—'
const eventSourceLabel=(event:Row)=>{const type=String(event.event_type||'');if(type==='cloud.aws.cloudtrail')return 'AWS CloudTrail';if(type==='cloud.azure.activity')return 'Azure Activity';if(type==='microsoft.entra.signin')return 'Microsoft Entra';const sourceType=String(event.source_type||'').toLowerCase();const eventSource=String(event.attributes?.source_name||'').toLowerCase();if(sourceType==='host_packet_headers'||sourceType==='windows_host_sensor'||sourceType==='windows'||type==='process.start'||event.attributes?.windows_event_id!==undefined||eventSource==='windows.security')return 'Windows endpoint';if(type==='net.conn'||type==='dns.query')return 'Network';return event.source_name||event.source_type||'Imported telemetry'}

function UploadRetentionSettings({user,setError}:{user:User;setError:(message:string)=>void}){const[days,setDays]=useState(30),[busy,setBusy]=useState(false),[saved,setSaved]=useState(false);useEffect(()=>{api<{upload_retention_days:number}>('/settings').then(value=>setDays(value.upload_retention_days)).catch(error=>setError(error instanceof Error?error.message:'Unable to load upload retention setting'))},[setError]);if(!user.roles.includes('administrator'))return null;async function save(){setBusy(true);setSaved(false);try{const value=await api<{upload_retention_days:number}>('/settings',{method:'PATCH',body:JSON.stringify({upload_retention_days:days})});setDays(value.upload_retention_days);setSaved(true)}catch(error){setError(error instanceof Error?error.message:'Unable to save upload retention setting')}finally{setBusy(false)}}return <div className="content"><section className="panel preferences"><div className="panel-head"><div><h2>{t('Imported source-file retention')}</h2><p>{t('Completed and failed import files are automatically removed after this many days. Ingestion jobs, normalized events, detections, cases, and audit history follow their own retention rules.')}</p></div></div><div className="preference-grid"><label>{t('Keep original import files (days)')}<input type="number" min={1} max={3650} value={days} onChange={event=>{setDays(Number(event.target.value));setSaved(false)}}/></label><button className="primary" disabled={busy||days<1||days>3650} onClick={()=>void save()}>{busy?'Saving…':'Save retention period'}</button>{saved&&<p className="preferences-note"><Check size={15}/>{t('Retention period saved. Expired files are removed by the daily cleanup task.')}</p>}</div><small>{t('Default: 30 days. Allowed range: 1–3650 days.')}</small></section></div>}

const localLogoutKey = 'sentinel-local-logout'
function rememberLocalLogout(value: boolean) {
  try { if(value) sessionStorage.setItem(localLogoutKey,'1');else sessionStorage.removeItem(localLogoutKey) } catch { /* Session storage may be unavailable. */ }
}
function localLogoutPending() {
  try { return sessionStorage.getItem(localLogoutKey)==='1' } catch { return false }
}
function logoutWarning(tr: boolean) {
  return tr ? 'Bu sekmede oturum kapatıldı. Sunucu çıkışı doğrulanamadı; devam etmek için yeniden giriş yapın.' : 'Signed out in this tab. Server sign-out was not confirmed; sign in again to continue.'
}

export default function App(){
 const[user,setUser]=useState<User|null>(null),[restoring,setRestoring]=useState(true),[requested,setSectionState]=useState<Section>(()=>(sectionFromHash(window.location.hash) as Section|null)||'Overview'),[error,setError]=useState(''),[busy,setBusy]=useState(false)
 const {language,theme,basic,change}=useDisplay(user)
 uiLanguage=language;setHttpLanguage(language);useEffect(()=>startAutoTranslate(language),[language,user]);useEffect(()=>{document.documentElement.lang=language==='tr'?'tr':'en';document.documentElement.dataset.theme=theme},[language,theme])
 useEffect(()=>{
  if(localLogoutPending()){setAccessToken('');setNotice(logoutWarning(uiLanguage==='tr'));setRestoring(false);return}
  api<{access_token:string;user:User}>('/auth/refresh',{method:'POST'}).then(r=>{setAccessToken(r.access_token);setUser(r.user)}).catch(()=>{}).finally(()=>setRestoring(false))
 },[])
 const[notice,setNotice]=useState('')
 const[deepFinding,setDeepFinding]=useState<string|null>(()=>detectionIdFromHash(window.location.hash))
 useEffect(()=>{const on=()=>setDeepFinding(detectionIdFromHash(window.location.hash));window.addEventListener('hashchange',on);return()=>window.removeEventListener('hashchange',on)},[])
 const setSection=useCallback((next:Section)=>{setSectionState(next);const hash=hashForSection(next);if(window.location.hash!==hash)window.location.hash=hash},[])
 useEffect(()=>{const onHash=()=>{const next=sectionFromHash(window.location.hash) as Section|null;if(next)setSectionState(next)};window.addEventListener('hashchange',onHash);return()=>window.removeEventListener('hashchange',onHash)},[])
 const [signingOut,setSigningOut]=useState(false), logoutPending=useRef(false)
 async function logout(idle=false){
  if(logoutPending.current)return
  logoutPending.current=true
  rememberLocalLogout(true)
  const revocation=endSession()
  setSigningOut(true);setNotice('');setUser(null)
  const confirmed=await revocation
  if(confirmed)rememberLocalLogout(false)
  const tr=uiLanguage==='tr'
  setNotice(!confirmed?logoutWarning(tr):idle?(tr?`${IDLE_MINUTES} dakika işlem yapılmadığı için oturum kapatıldı.`:`You were signed out after ${IDLE_MINUTES} minutes of inactivity.`):'')
  logoutPending.current=false
  setSigningOut(false)
 }
 setSessionLostHandler(()=>{if(!getAccessToken())return;setAccessToken('');setNotice(uiLanguage==='tr'?'Oturumunuz sona erdi. Devam etmek için yeniden giriş yapın.':'Your session has ended. Sign in again to continue.');setUser(null)})
 useIdleLogout(!!user,()=>void logout(true))
  // Response proposals waiting for a decision; polled so a second administrator notices without opening each case.
  const[approvals,setApprovals]=useState<{items:Record<string,any>[];waiting_for_me:number}>({items:[],waiting_for_me:0})
  const loadApprovals=useCallback(()=>{if(!user||!user.roles.some(role=>role==='administrator'||role==='analyst'||role==='auditor')){setApprovals({items:[],waiting_for_me:0});return}api<{items:Record<string,any>[];waiting_for_me:number}>('/cases/pending-approvals').then(setApprovals).catch(()=>{})},[user])
  useEffect(()=>{loadApprovals();const timer=window.setInterval(loadApprovals,20000);return()=>window.clearInterval(timer)},[loadApprovals])
 const [compact,setCompact]=useState(false)
 const feed=useAlarmFeed(user ? JSON.stringify([user.organization_id,user.id]) : '')
 if(restoring)return <div className="splash"><Shield/> {t('Loading secure workspace…')}</div>
 if(signingOut)return <div className="splash" role="status"><Shield/> {language==='tr'?'Oturum kapatılıyor…':'Signing out…'}</div>
 if(!user)return <>{notice&&<div className="session-notice" role="status">{notice}</div>}<Login onLogin={u=>{rememberLocalLogout(false);setNotice('');setUser(u)}}/></>
 const available=nav.filter(item=>item.label!=='Users'||user.roles.includes('administrator')).filter(item=>!['Network discovery','AI assistant','ML status','Automation'].includes(item.label)||user.roles.some(role=>role==='administrator'||role==='analyst'))
 const section=requested==='Settings'||available.some(n=>n.label===requested)?requested:'Overview'
 const visible=available.filter(n=>!basic||n.label===section||['Overview','Detections','Events','Cases','Hosts','AI assistant','ML status','Automation'].includes(n.label))
 const tr=language==='tr'
 const groups=[
   {title: language==='tr'?'İzleme':'Monitoring',labels:['Overview','Events','Hosts','Network discovery']},
   {title: language==='tr'?'İnceleme':'Investigation',labels:['Detections','Cases','Rules','AI assistant']},
   {title: language==='tr'?'Yönetim':'Management',labels:['ML status','Automation','Sensors','Ingestion','Cloud connectors','Notifications','Users','Audit']}
 ]
 const toggleLabel=language==='tr'?'Menüyü daralt veya genişlet':'Toggle sidebar'
 return <InvestigationSession key={JSON.stringify([user.organization_id,user.id])}><AlarmContext.Provider value={feed}><div className={compact?'shell compact':'shell'}><a className="skip-content" href="#content" onClick={e=>{e.preventDefault();document.getElementById("content")?.focus()}}>{language==="tr"?"İçeriğe geç":"Skip to content"}</a><aside className="sidebar"><div className="brand"><div className="brand-icon"><Shield/></div><div><b>{t('Sentinel')}<span>{t('AI')}</span></b><small>{t('EXTENDED DETECTION')}</small></div></div><button className="rail-toggle" aria-label={toggleLabel} title={toggleLabel} aria-expanded={!compact} onClick={()=>setCompact(!compact)}><PanelLeft size={17}/></button>
 <WorkspaceNav section={section} label={language==="tr"?"Ana menü":"Main menu"}>
   {groups.filter(group=>visible.some(item=>group.labels.includes(item.label))).map(group=><React.Fragment key={group.title}>
     <div className="nav-caption">{group.title}</div>
     {group.labels.map(label=>visible.find(item=>item.label===label)).map(n=>n && (
       <button aria-current={section===n.label?"page":undefined} key={n.label} title={translate(n.label,language)}
         className={`nav-item ${section===n.label?'active':''}`} onClick={()=>{setSection(n.label);setError('')}}>
         <n.icon size={17}/><span>{translate(n.label,language)}</span>
         {n.label==='Detections'&&feed.unread.length>0&&<em title={language==='tr'?'Yeni öncelikli alarmlar':'New priority alerts'}>{feed.unread.length}</em>}
         {n.label==='Cases'&&approvals.items.length>0&&<em title={t('Response proposals waiting for approval')}>{approvals.items.length}</em>}
       </button>
     ))}
   </React.Fragment>)}
 </WorkspaceNav><div className="side-bottom"><div className="lab-note"><b><Shield size={14}/> {translate('Lab mode',language)}</b><p>{translate('Automated response is disabled. Findings require analyst review.',language)}</p></div><button title={translate("Settings",language)} aria-current={section==="Settings" ?"page":undefined} className={`nav-item ${section==='Settings'?'active':''}`} onClick={()=>setSection('Settings')}><Settings size={17}/> {translate('Settings',language)}</button><div className="profile"><div className="avatar">{(user.full_name||user.email)[0].toUpperCase()}</div><div className="profile-text"><b>{user.full_name||user.email}</b><small>{user.roles.join(' · ')}</small></div><button aria-label={translate('Sign out',language)} title={translate('Sign out',language)} onClick={()=>void logout()}><LogOut size={16}/></button></div></div></aside><WorkspaceMain section={section} label={translate(section,language)}><header><div>{translate('Security operations',language)} <span>/</span> <b>{translate(section,language)}</b></div><div className="top-right"><CommandPalette language={language} items={[...available.map(({label})=>({id:label,name:translate(label,language)})),{id:'investigate' as const,name:language==='tr'?'Olayları incele · Ağ haritası ve zaman çizelgesi':'Investigate events · Network map and timeline'},{id:'Settings' as const,name:translate('Settings',language)}]} select={id=>{
  setSection(id==='investigate'?'Events':id)
  setError('')
  if(id==='investigate')requestAnimationFrame(()=>{
    const panel=document.querySelector<HTMLDetailsElement>('details.investigation')
    if(panel){panel.open=true;panel.querySelector('summary')?.focus();panel.scrollIntoView?.({block:'nearest'})}
  })
}}/><div className="dev-label"><i/> {translate('DEVELOPMENT LAB',language)}</div><Help key={JSON.stringify([user.organization_id,user.id])} tr={language==="tr"} error={error||""}/><AlarmBell key={JSON.stringify(["alarm-bell",user.organization_id,user.id])} feed={feed} language={language}/><button title={t('Notifications')} aria-label={t('Notifications')} onClick={()=>{setSection('Notifications');setError('')}}><Settings size={16}/></button><div className="avatar mini">{(user.full_name||user.email)[0].toUpperCase()}</div></div></header>
 <div className="display-options">
   <label>{tr?'Görünüm':'View'}
     <select value={basic?'basic':'pro'} onChange={e=>change({basic:e.target.value==='basic'})}>
       <option value="basic">{tr?'Temel':'Basic'}</option>
       <option value="pro">{tr?'Profesyonel':'Professional'}</option>
     </select>
   </label>
   <select aria-label={tr?'Arayüz dili':'Interface language'} value={language} onChange={e=>change({language:e.target.value==='tr'?'tr':'en'})}>
     <option value="tr">Türkçe</option><option value="en">English</option>
   </select>
   <button onClick={()=>setSection('Settings')}>{translate('Settings',language)}</button>
   <button onClick={()=>void logout()}>{translate('Sign out',language)}</button>
 </div>
 <Explore tr={language==='tr'} key={JSON.stringify([user.organization_id,user.id])} user={user} load={api}/>{error&&<ErrorToast message={error} closeLabel={t("Close")} dismiss={()=>setError('')}/>}{section==='Settings'?<>{user.roles.includes('administrator')&&<RecoveryJobs key={JSON.stringify(["recovery-jobs",user.organization_id,user.id])} actor={user.id} tr={language==='tr'}/>}<LicensePanel key={JSON.stringify([user.organization_id,user.id])} roles={user.roles} tr={language==='tr'} request={api}/><AccountLab key={JSON.stringify([user.organization_id,user.id,language])} tr={language==="tr"} roles={user.roles}/><Preferences language={language} theme={theme} user={user} onLanguage={language=>change({language})} onTheme={theme=>change({theme})} onUser={setUser} onLogout={()=>{setAccessToken('');setUser(null)}} setError={setError}/>{user.roles.includes("administrator")&&<UploadRetentionSettings user={user} setError={setError}/>}</>:<>{(section==='Overview'||section==='Cases')&&approvals.items.length>0&&<div className="content approvals-banner"><PendingApprovals items={approvals.items} language={language} setError={setError} apiRequest={api} reload={loadApprovals}/></div>}<ManagementLab section={section} tr={language==='tr'}/><Workspace section={section} user={user} setError={setError} busy={busy} setBusy={setBusy} setSection={setSection} apiRequest={api} language={language}/></>}<footer>{t('SentinelAI XDR')} <span>·</span> {translate('Local defensive monitoring',language)} <span>·</span> {translate('Findings are signals for investigation, not proof of compromise.',language)}</footer></WorkspaceMain>{deepFinding&&<ForensicDrawer canWrite={user.roles.some(role=>role==='administrator'||role==='analyst')} key={deepFinding} finding={{id:deepFinding}} language={language} close={()=>{window.location.hash=hashForSection('Detections')}}/>}</div></AlarmContext.Provider></InvestigationSession>
}

function Preferences({language,theme,user,onLanguage,onTheme,onUser,onLogout,setError}:{language:Language;theme:Theme;user:User;onLanguage:(v:Language)=>void;onTheme:(v:Theme)=>void;onUser:(user:User)=>void;onLogout:()=>void;setError:(message:string)=>void}){const[status,setStatus]=useState<MFAStatus|null>(null),[password,setPassword]=useState(''),[code,setCode]=useState(''),[secret,setSecret]=useState(''),[busy,setBusy]=useState(false),[recovery,setRecovery]=useState<string[]>([]);useEffect(()=>{api<MFAStatus>('/auth/mfa/status').then(setStatus).catch(e=>setError(e instanceof Error?e.message:'Unable to load MFA status'))},[setError]);async function begin(){setBusy(true);try{const result=await api<{secret:string}>('/auth/mfa/enroll',{method:'POST',body:JSON.stringify({current_password:password})});setSecret(result.secret)}catch(e){setError(e instanceof Error?e.message:'Unable to start MFA enrollment')}finally{setBusy(false)}}async function enable(){setBusy(true);try{const result=await api<AuthenticatedResponse>('/auth/mfa/enable',{method:'POST',body:JSON.stringify({code})});setAccessToken(result.access_token);onUser(result.user);setRecovery(result.recovery_codes||[]);setSecret('');setCode('');setPassword('');setStatus({enabled:true,required_for_organization:status?.required_for_organization||false,recovery_codes_remaining:result.recovery_codes?.length||0})}catch(e){setError(e instanceof Error?e.message:'Unable to enable MFA')}finally{setBusy(false)}}async function disable(){setBusy(true);try{await api('/auth/mfa/disable',{method:'POST',body:JSON.stringify({current_password:password,code})});onLogout()}catch(e){setError(e instanceof Error?e.message:'Unable to disable MFA')}finally{setBusy(false)}}async function setRequired(required:boolean){setBusy(true);try{await api('/auth/mfa/requirement',{method:'PATCH',body:JSON.stringify({required})});if(required){onLogout();return}setStatus(status?{...status,required_for_organization:false}:status)}catch(e){setError(e instanceof Error?e.message:'Unable to update organization MFA policy')}finally{setBusy(false)}}return <div className="content"><Heading eyebrow={translate('Preferences',language)} title={translate('Settings',language)} desc={translate('Choose how SentinelAI looks and which language it uses.',language)}/><section className="panel preferences"><div className="panel-head"><div><h2>{translate('Display preferences',language)}</h2><p>{translate('Changes apply immediately and are remembered on this browser.',language)}</p></div></div><div className="preference-grid"><label>{translate('Interface language',language)}<select value={language} onChange={e=>onLanguage(e.target.value as Language)}><option value="en">{t('English')}</option><option value="tr">{t('Türkçe')}</option></select></label><label>{translate('Theme',language)}<select value={theme} onChange={e=>onTheme(e.target.value as Theme)}><option value="dark">{translate('Dark',language)}</option><option value="light">{translate('Light',language)}</option><option value="contrast">{translate('High contrast',language)}</option></select></label></div><p className="preferences-note"><Shield size={15}/>{translate('Saved on this browser',language)}</p></section><ChangePassword language={language} apiRequest={api} setError={setError} onChanged={result=>{setAccessToken(result.access_token);onUser(result.user)}}/><Sessions language={language} setError={setError} apiRequest={api}/><section className="panel preferences"><div className="panel-head"><div><h2>{t('Multi-factor authentication')}</h2><p>{t('Use a TOTP authenticator such as Microsoft Authenticator, Google Authenticator, or 1Password.')}</p></div><span role="status">{status?t(status.enabled?'ENABLED':'NOT ENABLED'):null}</span></div>{status?.required_for_organization&&<p className="preferences-note"><Shield size={15}/>{t('Your organization requires MFA for every user.')}</p>}{recovery.length>0?<div><p>{t('Save these recovery codes securely. Each code works once, and they will not be shown again.')}</p><pre className="recovery-codes">{recovery.join('\n')}</pre><button className="primary" onClick={()=>setRecovery([])}>{t('I saved my recovery codes')}</button></div>:status?.enabled?<div className="preference-grid"><label>{t('Current password')}<input type="password" autoComplete="current-password" value={password} onChange={e=>setPassword(e.target.value)}/></label><label>{t('Authenticator or recovery code')}<input value={code} onChange={e=>setCode(e.target.value)} autoComplete="one-time-code"/></label><button className="secondary" disabled={busy||!password||!code} onClick={()=>void disable()}>{t('Disable MFA')}</button><p className="preferences-note">{status.recovery_codes_remaining} {t('recovery codes remain.')}</p></div>:secret?<div className="preference-grid"><p>{t('In your authenticator choose “enter setup key” and enter this secret:')}</p><code>{secret}</code><label>{t('Verification code')}<input value={code} onChange={e=>setCode(e.target.value)} autoComplete="one-time-code"/></label><button className="primary" disabled={busy||code.length<6} onClick={()=>void enable()}>{t(busy?'Enabling…':'Verify and enable MFA')}</button></div>:<div className="preference-grid"><label>{t('Current password')}<input type="password" autoComplete="current-password" value={password} onChange={e=>setPassword(e.target.value)}/></label><button className="primary" disabled={busy||password.length<1} onClick={()=>void begin()}>{t(busy?'Starting…':'Set up MFA')}</button></div>}{user.roles.includes('administrator')&&<div className="preference-grid"><label><input type="checkbox" checked={status?.required_for_organization||false} disabled={!status||busy||!status.enabled||!user.auth_methods?.includes('otp')} onChange={e=>void setRequired(e.target.checked)}/> {t('Require MFA for this organization (signs everyone out)')}</label><small>{t('Enable this only after you have signed in using your authenticator.')}</small></div>}</section></div>}

function Login({onLogin}:{onLogin:(u:User)=>void}){const[organizationSlug,setOrganizationSlug]=useState('default'),[email,setEmail]=useState('admin@localhost.local'),[password,setPassword]=useState(''),[code,setCode]=useState(''),[challenge,setChallenge]=useState(''),[setupSecret,setSetupSecret]=useState(''),[recoveryCodes,setRecoveryCodes]=useState<string[]>([]),[pendingAuth,setPendingAuth]=useState<AuthenticatedResponse|null>(null),[error,setError]=useState(''),[busy,setBusy]=useState(false);function finish(result:AuthenticatedResponse){setChallenge('');if(result.recovery_codes?.length){setPendingAuth(result);setRecoveryCodes(result.recovery_codes)}else{setAccessToken(result.access_token);onLogin(result.user)}}function handleSso(result:any){if(result.mfa_required){setChallenge(result.challenge_token);if(result.mfa_setup_required){api<{secret:string}>('/auth/mfa/setup',{method:'POST',body:JSON.stringify({challenge_token:result.challenge_token})}).then(value=>setSetupSecret(value.secret)).catch(e=>setError(e instanceof Error?e.message:'Unable to start MFA setup'))}}else finish(result as AuthenticatedResponse)}async function submit(e:React.FormEvent){e.preventDefault();setBusy(true);setError('');try{const result=await api<AuthenticatedResponse|MFAChallengeResponse>('/auth/login',{method:'POST',body:JSON.stringify({organization_slug:organizationSlug,email,password})});if('mfa_required'in result){setChallenge(result.challenge_token);if(result.mfa_setup_required){const setup=await api<{secret:string}>('/auth/mfa/setup',{method:'POST',body:JSON.stringify({challenge_token:result.challenge_token})});setSetupSecret(setup.secret)}}else finish(result)}catch(e){setError(e instanceof Error?e.message:'Unable to sign in')}finally{setBusy(false)}}async function verify(e:React.FormEvent){e.preventDefault();setBusy(true);setError('');try{finish(await api<AuthenticatedResponse>('/auth/mfa/verify',{method:'POST',body:JSON.stringify({challenge_token:challenge,code})}))}catch(e){setError(e instanceof Error?e.message:'Unable to verify MFA')}finally{setBusy(false)}}async function confirmSetup(e:React.FormEvent){e.preventDefault();setBusy(true);setError('');try{finish(await api<AuthenticatedResponse>('/auth/mfa/setup/confirm',{method:'POST',body:JSON.stringify({challenge_token:challenge,code})}))}catch(e){setError(e instanceof Error?e.message:'Unable to enable MFA')}finally{setBusy(false)}}if(recoveryCodes.length&&pendingAuth)return <div className="login-page"><section className="login-card"><div className="eyebrow">{t('SAVE THESE CODES')}</div><h1>{t('MFA is enabled')}</h1><p>{t('Store these recovery codes somewhere safe. Each works once.')}</p><pre className="recovery-codes">{recoveryCodes.join('\n')}</pre><button className="primary wide" onClick={()=>{setAccessToken(pendingAuth.access_token);onLogin(pendingAuth.user)}}>{t('I saved my codes — continue')}</button></section></div>;const submitChallenge=setupSecret?confirmSetup:verify;return <div className="login-page"><div className="login-art"><div className="glow-ring ring-a"/><div className="glow-ring ring-b"/><div className="login-floats" aria-hidden="true"><span>{t('Clear security overview')}</span><span>{t('Easy-to-review alerts')}</span><span>{t('Analyst-guided response')}</span></div><div className="login-shield"><Shield size={42}/></div><div className="login-wordmark">{t('SENTINEL')}<span>{t('AI')}</span></div><p>{t('Extended detection and response')}<br/>{t('for your local security lab.')}</p><small>{t('DEFENSIVE MONITORING · ANALYST LED')}</small></div><form className="login-card" onSubmit={challenge?submitChallenge:submit}><div className="eyebrow">{t('SECURE ACCESS')}</div><h1>{challenge?(setupSecret?t('Set up multi-factor authentication'):t('Verify your identity')):t('Welcome back')}</h1><p>{challenge?t('Enter the current code from your authenticator app.'):t('Sign in to your SentinelAI workspace.')}</p>{error&&<div className="form-error"><AlertTriangle size={16}/>{error}</div>}{!challenge?<><label>{t('Organization')}<input autoComplete="organization" required value={organizationSlug} onChange={e=>setOrganizationSlug(e.target.value.toLowerCase())}/></label><label>{t('Email address')}<input type="email" autoComplete="username" required value={email} onChange={e=>setEmail(e.target.value)}/></label><label>{t('Password')}<input type="password" autoComplete="current-password" required value={password} onChange={e=>setPassword(e.target.value)}/></label></>:<>{setupSecret&&<div><p>{t('Enter this setup key in your authenticator app:')}</p><code>{setupSecret}</code></div>}<label>{t(setupSecret?'Authenticator code':'Authenticator or recovery code')}<input autoComplete="one-time-code" required value={code} onChange={e=>setCode(e.target.value)}/></label></>}<button className="primary wide" disabled={busy}>{busy?(challenge?t('Verifying…'):t('Signing in…')):challenge?(setupSecret?t('Enable MFA'):t('Verify code')):t('Sign in securely')} <ArrowDownToLine size={16}/></button>{!challenge&&<OIDCButton organizationSlug={organizationSlug} onResult={handleSso} onError={setError}/>}{!challenge&&<div className="hint"><Shield size={14}/> {t('Development credentials are set in your local .env file.')}</div>}</form></div>}

function Workspace({section,user,setError,busy,setBusy,setSection,apiRequest,language}:{section:Section;user:User;setError:(s:string)=>void;busy:boolean;setBusy:(b:boolean)=>void;setSection:(section:Section)=>void;apiRequest:(path:string,init?:RequestInit)=>Promise<any>;language:Language }){
 if(section==='AI assistant')return <div className="content"><Assistant language={language} apiRequest={apiRequest} pageHeading/></div>
 if(section==='ML status')return <div className="content"><MlStatus language={language} apiRequest={apiRequest}/></div>
 if(section==='Automation')return <div className="content">
   <strong>{language==='tr'?'Yalnızca simülasyon · Cihazlara müdahale edilmez':'Simulation only · No device changes'}</strong>
   <AutomationCenter language={language} apiRequest={apiRequest}/>
 </div>
 if(section==='Overview')return <BentoOverview roles={user.roles} storage={'sentinel.layout.v1.'+JSON.stringify([user.organization_id,user.id])} canWrite={user.roles.some(role=>role==='administrator'||role==='analyst')} language={language} setError={setError} setSection={setSection}/>;if(section==='Ingestion')return <Ingestion setError={setError} busy={busy} setBusy={setBusy}/>;if(section==='Sensors')return <SensorControl user={user} setError={setError}/>;if(section==='Network discovery')return <NetworkDiscovery setError={setError}/>;if(section==='Cloud connectors')return <CloudConnectors user={user} language={language} setError={setError} apiRequest={apiRequest}/>;if(section==='Notifications')return <Notifications user={user} language={language} setError={setError} apiRequest={apiRequest}/>;if(section==='Users')return <Users user={user} language={language} setError={setError} apiRequest={apiRequest}/>;return <DataView key={section} section={section} user={user} setError={setError}/>}
function Heading({eyebrow,title,desc,action}:{eyebrow:string;title:string;desc:string;action?:React.ReactNode}){return <div className="heading"><div><div className="eyebrow">{t(eyebrow)}</div><h1>{t(title)}</h1><p>{t(desc)}</p></div>{action}</div>}
function Empty({text}:{text:string}){return <div className="empty"><div><Search size={18}/></div><p>{t(text)}</p></div>}
function Ingestion({setError,busy,setBusy}:{setError:(s:string)=>void;busy:boolean;setBusy:(b:boolean)=>void}){
 const [{page,delayed},setHistory]=useState<{page:Page<Row>|null;delayed:boolean}>({page:null,delayed:false})
 const [pending,setPending]=useState(true),[failed,setFailed]=useState(false)
 useEffect(()=>{
   if(!page||failed)return
   // Three polling intervals without a confirmed result. A slow read may still succeed.
   const timer=window.setTimeout(()=>{
     setHistory(current=>current.page===page?{page,delayed:true}:current)
   },15000)
   return ()=>window.clearTimeout(timer)
 },[page,failed])
 const [adapter,setAdapter]=useState('generic_json'),[file,setFile]=useState<File|null>(null)
 const active=useRef<symbol>()
 const load=useCallback(async(silent=false)=>{
   const request=Symbol()
   active.current=request
   if(!silent)setPending(true)
   try{
     const next=await api<Page<Row>>('/ingest/jobs?page_size=30')
     if(active.current!==request)return
     if(!Array.isArray(next?.items)||!Number.isSafeInteger(next.total)||next.total<next.items.length||
        (!next.items.length&&next.total!==0))throw Error('Invalid ingestion jobs page')
     // Validate the whole page before replacing the last confirmed rows and total.
     const ids=new Set<string>()
     const timestamp=(value:unknown)=>typeof value==='string'&&Number.isFinite(Date.parse(value))
     for(const job of next.items){
       if(!job||typeof job.id!=='string'||!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(job.id)||
          ids.has(job.id.toLowerCase()))throw Error('Invalid ingestion job ID')
       ids.add(job.id.toLowerCase())
       if(![job.original_filename,job.adapter,job.status].every(v=>typeof v==='string'&&v.trim())||
          !timestamp(job.created_at)||(job.started_at!=null&&!timestamp(job.started_at)))throw Error('Invalid ingestion job')
       const stats=job.stats
       if(!stats||typeof stats!=='object'||Array.isArray(stats)||
          ![stats.accepted,stats.quarantined].every(n=>n===undefined||(Number.isSafeInteger(n)&&n>=0)))
         throw Error('Invalid ingestion job statistics')
     }
     setHistory({page:next,delayed:false})
     setFailed(false)
   }catch{
     if(active.current===request)setFailed(true)
   }finally{
     if(active.current===request){active.current=undefined;setPending(false)}
   }
 },[])
 useEffect(()=>{
   void load()
   // Slow reads must be able to finish. A manual or post-upload refresh supersedes a poll.
   const timer=window.setInterval(()=>{if(!active.current)void load(true)},5000)
   return ()=>{window.clearInterval(timer);active.current=undefined}
 },[load])
 const tr=uiLanguage==='tr'
 const jobs=page?.items.slice(0,30)??[]
 const scope=page&&page.total>jobs.length
   ?(tr?`Toplam ${page.total} görevden en yeni ${jobs.length} görev gösteriliyor.`:`Showing the latest ${jobs.length} of ${page.total} jobs.`)
   :(tr?'En fazla son 30 görev gösterilir.':'Shows up to 30 of the most recent jobs.')
 async function upload(e:React.FormEvent){e.preventDefault();if(!file)return;setBusy(true);try{const form=new FormData();form.append('file',file);form.append('adapter',adapter);await api('/ingest/upload',{method:'POST',body:form});setFile(null);await load()}catch(e){setError(e instanceof Error?e.message:'Upload failed')}finally{setBusy(false)}}return <div className="content"><Heading eyebrow={t('TELEMETRY PIPELINE')} title={t('Ingestion')} desc={t('Import authorized log files and review processing jobs. Live sensor events appear in Events and Hosts.')}/><section className="panel guide">
   <div className="panel-head"><div>
     <h2>{tr?'İzole laboratuvarda ilk demo':'First demo in an isolated lab'}</h2>
     <p>{tr?'Yalnızca sentetik olarak işaretlenmiş örneği kullanın. Örnek yüklüyse Olaylar ekranından başlayın.'
       :'Use only the labelled synthetic sample. If it is already loaded, start in Events.'}</p>
   </div><Activity size={18}/></div>
   <div className="guide-item"><i>01</i><div>
     <b>{tr?'Örnek dosya ve biçimi':'Sample file and format'}</b>
     <p><code>data/samples/<wbr/>auth_and_network_<wbr/>synthetic.json</code> · {t('Generic JSON')}</p>
   </div></div>
   <div className="guide-item"><i>02</i><div>
     <b>{tr?'Son görevler bölümünde durumu kontrol edin':'Check the job status in Recent jobs'}</b>
     <p>{tr?'Bir kaydın kabul edilmesi kural eşleşmesini garanti etmez. Tespitler bölümünde bulgu varsa kanıt olarak gösterilen olayları inceleyin.'
       :'Accepted records do not guarantee a rule match. If Detections shows a finding, review the events listed as evidence.'}</p>
   </div></div>
   <div className="guide-item"><i>03</i><div>
     <b>{tr?'Canlı veri toplama ayrı yetki gerektirir':'Live collection requires separate authorization'}</b>
     <p>{tr?'Canlı veri toplama demo ve kontrollü pilot kapsamı dışındadır. Windows oturum açma ve süreç kayıtlarının toplanması isteğe bağlıdır ve ilgili denetim ilkelerini gerektirir.'
       :'Live collection is outside the demo and controlled pilot. Collecting Windows sign-in and process events is optional and requires the relevant audit policies.'}</p>
   </div></div>
 </section><div className="ingest-grid"><form className="panel upload-panel" onSubmit={upload}><div className="panel-head"><div><h2>{t('Import telemetry')}</h2><p>{t('JSON, JSON Lines, or CSV · max 10 MiB')}</p></div><Upload size={18}/></div><label className="file-drop"><input type="file" accept=".json,.csv,.log" onChange={e=>setFile(e.target.files?.[0]||null)}/><span><FileUp size={22}/></span><b>{file?.name||'Choose a file or drop it here'}</b><small>{file?`${(file.size/1024).toFixed(0)} KB selected`:'Accepted: JSON, CSV, Zeek/Suricata, CloudTrail, Azure Activity, Entra sign-in'}</small></label><label className="field-label">{t('Parser adapter')}<select value={adapter} onChange={e=>setAdapter(e.target.value)}><option value="generic_json">{t('Generic JSON')}</option><option value="generic_csv">{t('Generic CSV')}</option><option value="zeek_json">{t('Zeek conn.log JSON')}</option><option value="suricata_eve">{t('Suricata EVE JSON')}</option><option value="aws_cloudtrail">{t('AWS CloudTrail JSON')}</option><option value="azure_activity">{t('Azure Activity Log JSON')}</option><option value="entra_signin">{t('Microsoft Entra sign-in JSON')}</option></select></label><button className="primary" disabled={!file||busy}><Upload size={15}/>{busy?'Uploading…':'Upload and process'}</button></form><section className="panel guide"><div className="panel-head"><div><h2>{t('Input guide')}</h2><p>{t('What to expect from an import')}</p></div></div>{[['01','Validate the source','Import telemetry only from systems you are authorized to monitor.'],['02','Review the job','Malformed records are quarantined and summarized in job results.'],['03','Investigate findings','Rule thresholds are lab defaults; confirm evidence before conclusions.']].map(([n,t,p])=><div className="guide-item" key={n}><i>{n}</i><div><b>{t}</b><p>{p}</p></div></div>)}</section></div>
 <section className="panel jobs">
   <div className="panel-head">
     <div><h2>{t('Recent jobs')}</h2><p>{scope}</p></div>
     <button className="icon-button" onClick={()=>void load()} aria-label={t('Refresh')}><RefreshCw size={16}/></button>
   </div>
   <div role="status" aria-atomic="true">
     {pending?<p className="muted-note">{page
       ?(tr?'İçe aktarma görevleri yenileniyor…':'Refreshing ingestion jobs…')
       :(tr?'İçe aktarma görevleri yükleniyor…':'Loading ingestion jobs…')}</p>
       :page&&!failed&&!delayed&&!jobs.length?<Empty text={t('No ingestion jobs yet.')}/>:null}
   </div>
   {(failed||delayed)&&(page||!pending)&&<p role="alert" className="field-error">{delayed&&!failed
     ?(tr?'Yenileme gecikti. Liste güncel olmayabilir. Yenile düğmesiyle tekrar deneyin.':'Refresh is delayed. The list may be out of date. Use Refresh to try again.')
     :page
     ?(tr?'İçe aktarma görevleri yenilenemedi. Son başarılı sonuç gösteriliyor.':'Could not refresh ingestion jobs. The last successful result is shown.')
     :(tr?'İçe aktarma görevleri alınamadı. Yenile düğmesiyle tekrar deneyin.':'Could not load ingestion jobs. Use Refresh to try again.')}
     {page&&!jobs.length&&(tr?' Önceki listede görev yoktu.':' The previous list was empty.')}
   </p>}
   {jobs.length>0&&<div className="table-wrap"><table><thead><tr><th>{t('FILE')}</th><th>{t('ADAPTER')}</th><th>{t('STATUS')}</th><th>{t('RESULT')}</th><th>{t('STARTED')}</th></tr></thead><tbody>{jobs.map(j=><tr key={j.id}><td><b data-no-translate>{j.original_filename}</b></td><td>{j.adapter}</td><td><span className={`status ${j.status}`}>{j.status}</span></td><td>
     {j.stats.accepted===undefined?(tr?'Kabul edilen: Bilinmiyor':'Accepted: Unknown'):`${j.stats.accepted} ${t('accepted')}`}
     {' · '}
     {j.stats.quarantined===undefined?(tr?'Karantinaya alınan: Bilinmiyor':'Quarantined: Unknown'):`${j.stats.quarantined} ${t('quarantined')}`}
   </td><td>{date(j.started_at||j.created_at)}</td></tr>)}</tbody></table></div>}
 </section></div>
}

export function SensorControl({user,setError}:{user:User;setError:(s:string)=>void}){
 const[controller,setController]=useState<Row|null>(null),[adapters,setAdapters]=useState<Row[]>([]),[sessions,setSessions]=useState<Row[]>([]),[selected,setSelected]=useState(''),[windowsEvents,setWindowsEvents]=useState(false),[processEvents,setProcessEvents]=useState(false),[endpointEvents,setEndpointEvents]=useState(false),[enforceBlocks,setEnforceBlocks]=useState(false),[allowIsolation,setAllowIsolation]=useState(false),[allowAccountDisable,setAllowAccountDisable]=useState(false),[busy,setBusy]=useState(false),[message,setMessage]=useState(''),[failure,setFailure]=useState(false)
 const refresh=useCallback(async()=>{try{const status=await sensorControl<Row>('/status');setController(status);if(status.last_error){setFailure(true);setMessage(status.last_error)}const result=await sensorControl<{items:Row[]}>('/interfaces');setAdapters(result.items);setSelected(current=>result.items.some(item=>item.capture_interface===current)?current:(result.items.find(item=>/Wi.?Fi/i.test(item.display_name)&&item.addresses?.some((address:string)=>!address.startsWith('169.254.')&&!address.startsWith('fe80:')))?.capture_interface||result.items.find(item=>item.addresses?.some((address:string)=>!address.startsWith('169.254.')&&!address.startsWith('fe80:')))?.capture_interface||result.items[0]?.capture_interface||''))}catch{setController(null);setAdapters([]);setSelected('')}try{setSessions(await api<Row[]>('/ingest/live/sessions?page_size=50'))}catch(e){setError(e instanceof Error?e.message:'Unable to load sensor sessions')}},[setError])
 useEffect(()=>{void refresh();const timer=window.setInterval(()=>void refresh(),4000);return()=>window.clearInterval(timer)},[refresh])
 const hostSource=controller?.host_name?`${controller.host_name}-live-sensor`:''
 const blockingSession=sessions.find(row=>(row.state==='online'||row.start_blocked===true)&&((controller?.sensor_id&&row.sensor_id===controller.sensor_id)||row.source_name===hostSource))
 async function start(){setBusy(true);setFailure(false);setMessage('Starting sensor and waiting for its first API heartbeat…');try{await sensorControl('/capture/start',{method:'POST',body:JSON.stringify({interface:selected,windows_events:windowsEvents,process_events:processEvents,endpoint_events:endpointEvents,enforce_blocks:enforceBlocks,allow_isolation:allowIsolation,allow_account_disable:allowAccountDisable})});for(let attempt=0;attempt<20;attempt++){const status=await sensorControl<Row>('/status');setController(status);if(status.last_error)throw Error(status.last_error);if(!status.running)throw Error('The sensor process exited before it could report in. Check Npcap, adapter permissions, and the sensor log.');const latest=await api<Row[]>('/ingest/live/sessions?page_size=50');setSessions(latest);const session=latest.find(row=>row.sensor_id===status.sensor_id&&row.state==='online');if(session){setFailure(false);setMessage('Sensor is online on '+selected+'. '+(session.stats?.accepted||0)+' records received so far.');return}await new Promise(resolve=>window.setTimeout(resolve,500))}throw Error('The sensor process is running but has not reported its first heartbeat. Check the API connection and sensor credentials.')}catch(e){setFailure(true);setMessage(e instanceof TypeError?'Cannot reach the local sensor controller. Open the app at http://127.0.0.1:8080 and make sure the elevated controller is still running.':e instanceof Error?e.message:'Could not start the sensor.')}finally{await refresh();setBusy(false)}}
 async function stop(){setBusy(true);setFailure(false);setMessage('');try{const result=await sensorControl<Row>('/capture/stop',{method:'POST',body:'{}'});setMessage(result.message||'Stopping sensor and finishing queued records…');await refresh()}catch(e){setMessage(e instanceof Error?e.message:'Could not stop the sensor.')}finally{setBusy(false)}}
 const active=controller?.running===true
 return <div className="content"><Heading eyebrow={t('SENSOR HEALTH')} title={t('Sensors')} desc={t('Start or stop this computer’s passive sensor and watch its live heartbeat.')}/><section className="panel sensor-control"><div className="panel-head"><div><h2>{t('Windows host sensor')}</h2><p>{t('Captures only traffic visible to this computer’s selected network adapter.')}</p></div><span className={`status ${active?'completed':controller?'disabled':'processing'}`}>{active?'Controller running':controller?'Controller ready':'Controller unavailable'}</span></div>{!controller&&<div className="sensor-setup"><div><b>{t('One-time setup')}</b><p>{t('The secure local bridge must run on your Windows computer so the dashboard can control its network card. Open PowerShell as Administrator in the project folder and run:')}</p><code>.\start_sensor_controller.ps1</code><small>{t('Leave that window open or minimized while using the buttons here, then refresh this page.')}</small></div></div>}{controller&&['waiting','gave_up','revoked'].includes(controller.restart_state)&&<p className="offline-lock" role="status">{controller.restart_state==='waiting'?t('The sensor stopped unexpectedly and will be restarted automatically with the same settings.'):controller.restart_state==='gave_up'?t('The sensor stopped several times in an hour and was not restarted again. Check the log, then start it by hand.'):t('This sensor’s access was revoked. Register it again to use it.')}</p>}<div className="sensor-controls"><label className="field-label">{t('Network adapter')}<select value={selected} onChange={event=>setSelected(event.target.value)} disabled={!controller||active||busy}><option value="">{t('Select an active adapter…')}</option>{adapters.map(item=><option key={item.capture_interface} value={item.capture_interface}>{item.display_name}{item.addresses?.length?` · ${item.addresses.join(', ')}`:' · no IP address'}</option>)}</select></label><div className="sensor-options"><label><input type="checkbox" checked={windowsEvents} onChange={event=>setWindowsEvents(event.target.checked)} disabled={active||busy}/> {t('Include new Windows sign-in events')}</label><label><input type="checkbox" checked={processEvents} onChange={event=>setProcessEvents(event.target.checked)} disabled={active||busy}/> {t('Include process starts (4688 audit required)')}</label><label><input type="checkbox" checked={endpointEvents} onChange={event=>setEndpointEvents(event.target.checked)} disabled={active||busy}/> {t('Include Windows account/group, service, task and security changes (e.g. 4720, 4732, 4697, 4698, 4719, 1102)')}</label><label><input type="checkbox" checked={enforceBlocks} onChange={event=>setEnforceBlocks(event.target.checked)} disabled={active||busy}/> {t('Allow this computer to apply approved IP blocks in Windows Firewall (time-limited; its own addresses, gateway and DNS are never blocked)')}</label><label><input type="checkbox" checked={allowIsolation} onChange={event=>setAllowIsolation(event.target.checked)} disabled={active||busy}/> {t('Allow this computer to be isolated from the network when approved (time-limited; only the SentinelAI server stays reachable, and it is lifted if the sensor stops)')}</label><label><input type="checkbox" checked={allowAccountDisable} onChange={event=>setAllowAccountDisable(event.target.checked)} disabled={active||busy}/> {t('Allow approved disabling of a local Windows account on this computer (time-limited; built-in accounts, your own account and the last administrator are never disabled)')}</label></div><div className="sensor-actions">{!active?<button className="primary" onClick={()=>void start()} disabled={!controller||!selected||busy||!!blockingSession}><Play size={15}/>{busy?'Starting…':'Start sensor'}</button>:<button className="sensor-stop" onClick={()=>void stop()} disabled={busy}><Square size={14}/>{busy?'Stopping…':'Stop sensor'}</button>}<button className="secondary" onClick={()=>void refresh()} disabled={busy}><RefreshCw size={15}/> {t('Refresh')}</button></div>{blockingSession&&!active&&<p className="sensor-warning" role="status">{blockingSession.state==='online'?t('A sensor from this computer is already online. Stop its existing PowerShell session before starting another one.'):t('A running session has a receipt ahead of server time. Contact is unverified; another session is blocked for safety. Check the server clock and refresh.')}</p>}{message&&<p className={failure||controller?.last_error?'sensor-warning':'sensor-message'}>{message}</p>}</div></section><div className="disclaimer"><Shield size={16}/><span><b>{t('Privacy and coverage')}</b> {t('Network collection is passive and header-only. Optional Windows sign-in, process and endpoint/security events are off until selected. A heartbeat confirms the sensor checked in; it does not confirm full network visibility.')}</span></div>{user.roles.includes('administrator')&&<SensorRegistry setError={setError}/>}<section className="panel data-panel"><div className="panel-head"><div><h2>{t('Recent sensor sessions')}</h2><p>{t('Automatically refreshed every four seconds')}</p></div><span>{sessions.length} {t('sessions')}</span></div>{sessions.length?<div className="table-wrap"><table><thead><tr><th>{t('SENSOR')}</th><th>{t('STATE')}</th><th>{t('LAST SIGNAL')}</th><th>{t('RECORDS')}</th><th>{t('SESSION STARTED')}</th></tr></thead><tbody>{sessions.map(row=><tr key={row.id}><td><b>{row.source_name}</b><small>{row.host_name||t('Sensor session (host name not reported)')}{row.sensor_id?` · ID ${row.sensor_id.slice(0,8)}`:''}{row.sensor_version?` · v${row.sensor_version}`:''}</small><small>{row.capabilities?.length?row.capabilities.join(' · '):'Legacy session; capabilities not reported'}</small></td><td><span className={`status ${row.state==='online'?'completed':row.state==='stale'?'processing':'disabled'}`}>{row.state==='online'?'Online':row.state==='stale'?'Signal delayed':'Stopped'}</span></td><td>{date(row.last_heartbeat_at)}</td><td>{(row.stats?.accepted||0).toLocaleString(uiLanguage==='tr'?'tr-TR':'en-US')}</td><td>{date(row.started_at)}</td></tr>)}</tbody></table></div>:<Empty text={t('No sensor sessions yet.')}/>}</section></div>
}

const discoveryPorts=[{port:22,service:'SSH'},{port:53,service:'DNS'},{port:80,service:'Web (HTTP)'},{port:135,service:'Windows RPC'},{port:139,service:'Windows file sharing'},{port:443,service:'Web (HTTPS)'},{port:445,service:'Windows file sharing'},{port:3389,service:'Remote Desktop'},{port:5432,service:'PostgreSQL'},{port:8000,service:'Web application'},{port:8080,service:'Web application'},{port:8443,service:'Secure web application'}]
function NetworkDiscovery({setError:_setError}:{setError:(s:string)=>void}){
 const[target,setTarget]=useState(''),[ports,setPorts]=useState<number[]>([80,443,445,3389]),[authorized,setAuthorized]=useState(false),[status,setStatus]=useState<Row|null>(null),[busy,setBusy]=useState(false),[message,setMessage]=useState('')
 const refresh=useCallback(async()=>{try{setStatus(await sensorControl<Row>('/network-scan/status'))}catch(error){setStatus(null);setMessage(error instanceof Error?error.message:'Local scanner is unavailable. Start the Windows sensor controller.')}},[])
 useEffect(()=>{void refresh();const timer=window.setInterval(()=>void refresh(),1500);return()=>window.clearInterval(timer)},[refresh])
 async function start(){setBusy(true);setMessage('');try{const result=await sensorControl<Row>('/network-scan/start',{method:'POST',body:JSON.stringify({target,ports,authorized})});setStatus(result)}catch(error){setMessage(error instanceof Error?error.message:'Could not start the network scan.')}finally{setBusy(false)}}
 async function stop(){setBusy(true);try{setStatus(await sensorControl<Row>('/network-scan/stop',{method:'POST',body:'{}'}))}catch(error){setMessage(error instanceof Error?error.message:'Could not stop the scan.')}finally{setBusy(false)}}
 const running=status?.state==='running',progress=status?.total_hosts?Math.min(100,Math.round(status.completed_hosts/status.total_hosts*100)):0
 const portPatterns=(status?.results||[]).map((host:Row)=>host.ports?.filter((item:Row)=>item.state==='open').map((item:Row)=>item.port).sort((a:number,b:number)=>a-b).join(',')||'')
 const uniformOpenPattern=portPatterns.length>=3&&new Set(portPatterns).size===1&&Boolean(portPatterns[0])
  return <div className="content"><Heading eyebrow={t('AUTHORIZED NETWORK CHECK')} title={t('Network discovery')} desc={t('Find responsive devices and selected common services on a private network you are authorized to check.')}/><section className="panel discovery-form"><div className="panel-head"><div><h2>{t('Choose the network to check')}</h2><p>{t('The scan runs from this Windows computer, not from the SentinelAI server.')}</p></div><Network size={18}/></div><label className="discovery-target">{t('Private network range')}<input value={target} onChange={event=>setTarget(event.target.value)} placeholder="192.168.1.0/24" disabled={running} autoComplete="off"/><small>{t('Use the network range shown by your router or IT administrator. Maximum 256 addresses; public and link-local ranges are blocked.')}</small></label><div className="discovery-port-label">{t('Services to check')} <small>{t('Choose up to 12 common ports')}</small></div><div className="discovery-ports">{discoveryPorts.map(item=><label key={item.port}><input type="checkbox" checked={ports.includes(item.port)} disabled={running||(!ports.includes(item.port)&&ports.length>=12)} onChange={event=>setPorts(current=>event.target.checked?[...current,item.port]:current.filter(port=>port!==item.port))}/><span>{t(item.service)}</span><code>{item.port}</code></label>)}</div><label className="discovery-consent"><input type="checkbox" checked={authorized} onChange={event=>setAuthorized(event.target.checked)} disabled={running}/><span>{t('I confirm I am authorized to scan this private network.')}</span></label><div className="sensor-actions">{running?<button className="sensor-stop" disabled={busy} onClick={()=>void stop()}><Square size={14}/>{t('Stop scan')}</button>:<button className="primary" disabled={busy||!authorized||!target.trim()||!ports.length} onClick={()=>void start()}><Play size={15}/>{status?.state==='completed'||status?.state==='stopped'?t('Run scan again'):t('Discover devices')}</button>}<button className="secondary" disabled={busy} onClick={()=>void refresh()}><RefreshCw size={15}/>{t('Refresh')}</button></div>{message&&<p className="sensor-warning">{message}</p>}</section><section className="discovery-privacy"><Shield size={16}/><span><b>{t('Safe limits')}</b> {t('TCP responses are checked and selected protocols are probed. Service names are confirmed only when the device replies using that protocol; other open ports are marked unverified.')} {t('ARP host discovery is attempted on directly connected IPv4 networks; selected TCP ports are checked on all target addresses. This scan does not exploit vulnerabilities, log in to devices, or change settings.')}</span></section>{status&&status.state!=='idle'&&<section className="panel discovery-results"><div className="panel-head"><div><h2>{t('Scan results')}</h2><p>{status.target} · {status.completed_hosts||0}/{status.total_hosts||0} {t('addresses checked')} · {status.responsive_hosts??status.results?.length??0} {t('devices responded')} · {status.ports?.length||0} {t('ports selected')} · {t('Scan ID')} {status.scan_id?.slice(0,8)} · {t('Started')} {date(status.started_at)} · {status.duration_seconds??'—'}s</p></div><span className={'status '+(running?'processing':status.state==='completed'?'completed':status.state==='failed'?'failed':'disabled')}>{t(status.state==='running'?'Scanning':status.state==='completed'?'Completed':status.state==='stopped'?'Stopped':status.state==='failed'?'Failed':'Ready')}</span></div>{running&&<div className="discovery-progress"><div><span>{t('Checking devices')} · {status.completed_hosts||0}/{status.total_hosts}</span><b>{progress}%</b></div><i><span style={{width:`${progress}%`}}/></i></div>}{uniformOpenPattern&&<p className="discovery-warning">{t('Several devices reported the same open-port pattern. A firewall or network proxy may be answering for them; verify these results before treating them as services.')}</p>}{status.error&&<p className="sensor-warning">{status.error}</p>}{status.results?.length?<div className="discovery-hosts">{status.results.map((host:Row)=><article key={host.address}><div className="discovery-host-head"><Network size={17}/><b>{host.address}</b><span>{host.state==='up'?t('Host responding'):t('Host status unknown')}</span><span>{host.discovered_by?.includes('ARP')?t('Discovered on local network'):t('Responded on selected ports')}</span><small>{host.ports.filter((item:Row)=>item.state==='open').length} {t('OPEN')} · {host.ports.filter((item:Row)=>item.state==='closed').length} {t('CLOSED')} · {host.ports.filter((item:Row)=>item.state==='filtered').length} {t('FILTERED')}</small></div><div className="discovery-services">{host.ports.map((item:Row)=><span key={item.port} className={`scan-port ${item.state}`}><code>{item.port}</code><b>{t(item.state.toUpperCase())}</b><span>{item.identified?t(item.service):`${t('Service unverified')} · ${t(item.port_hint)}`}</span>{item.product&&<small>{item.product}</small>}</span>)}</div></article>)}</div>:<div className="empty"><div><Search size={17}/></div><p>{running?t('Results will appear as devices respond.'):status.state==='completed'?t('No device response was detected. Hotspot isolation or firewalls can hide devices.'):t('No devices found yet.')}</p></div>}</section>}<div className="discovery-note"><b>{t('What this scan can see')}</b><p>{t('A device appears only when it responds on at least one selected port. Firewalls may hide devices or services, so an empty result does not prove that the network has no devices.')}</p></div></div>
}

type RegistrySensor = SensorRow & ManagedSensor & { revoked_at?: string | null }
function SensorRegistry({setError}:{setError:(s:string)=>void}){
 const[sensors,setSensors]=useState<RegistrySensor[]>([]),[passwords,setPasswords]=useState<Record<string,string>>({}),[busy,setBusy]=useState(false),[enrollOpen,setEnrollOpen]=useState(false),[revokeTarget,setRevokeTarget]=useState<Row|null>(null)
 // The server returns the generated password once. It is handed to the administrator as a file and never kept in the page afterwards.
 const load=useCallback(async()=>{try{setSensors(await api<RegistrySensor[]>('/ingest/live/sensors'))}catch(e){setError(e instanceof Error?e.message:'Unable to load registered sensors')}},[setError])
 useEffect(()=>{void load();const timer=window.setInterval(()=>void load(),15000);return()=>window.clearInterval(timer)},[load])
 async function rotate(sensorId:string){const password=passwords[sensorId]||'';if(password.length<12){setError('Sensor passwords must be at least 12 characters.');return}setBusy(true);try{await api('/ingest/live/sensors/'+sensorId+'/rotate-credential',{method:'POST',body:JSON.stringify({password})});setPasswords(current=>({...current,[sensorId]:''}));await load();setError('Sensor credential rotated. Update SENTINEL_SENSOR_PASSWORD in the host .env file and restart its controller.')}catch(e){setError(e instanceof Error?e.message:'Unable to rotate sensor credential')}finally{setBusy(false)}}
 return <details open className="panel data-panel sensor-registry"><summary className="panel-head"><div><h2>{t('Registered sensors')}</h2><p>{t('Enrollment, last check-in, and credential lifecycle')}</p></div><button className="icon-button" aria-label={t('Refresh registered sensors')} onClick={event=>{event.stopPropagation();void load()}} disabled={busy}><RefreshCw size={16}/></button></summary><div className="registry-actions"><button type="button" className="primary" onClick={()=>setEnrollOpen(true)}>{t('Register a new sensor')}</button><small>{t('Each computer needs its own credentials. The sensor program itself comes from')} <code>scripts\package_sensor.ps1</code>{t('; see “Sensors on other computers” in the operations guide.')}</small></div>{sensors.length>0&&<BulkPolicy sensors={sensors} tr={uiLanguage==="tr"} reload={load}/>}{sensors.length?<div className="table-wrap" tabIndex={0} role="region" aria-label={t('Registered sensors')} style={{overflowX:'auto'}}><table><thead><tr><th>{t('SENSOR')}</th><th>{t('CREDENTIAL')}</th><th>{t('STATUS')}</th><th>{t('LAST SIGNAL')}</th><th>{t('ACCESS')}</th></tr></thead><tbody>{sensors.map(sensor=><tr key={sensor.sensor_id}><td><b><Pulse online={hasCurrentContact(sensor)} label={hasCurrentContact(sensor)?t('online'):t('offline')}/> {sensor.host_name||sensor.source_name}</b>{sensor.host_name&&sensor.source_name&&sensor.host_name!==sensor.source_name&&<small>{sensor.source_name}</small>}<small>{sensor.sensor_id}</small><small>{sensor.sensor_version?'v'+sensor.sensor_version+' · ':''}{sensor.capabilities?.join(' · ')||'No capabilities reported'}</small></td><td>{sensor.credential_email}</td><td><span className={'status '+(sensor.status==='active'?'completed':'disabled')}>{sensor.status}</span>{sensor.status==='active'&&<span className={'status '+(hasCurrentContact(sensor)?'completed':'disabled')} >{hasCurrentContact(sensor)?t('online'):t('offline')}</span>}</td><td><SensorContact sensor={sensor} language={uiLanguage}/><DeliveryPolicy sensor={sensor} tr={uiLanguage==="tr"} reload={load}/></td><td><div className="sensor-registry-actions">{sensor.status==='active'?<><input aria-label={'New password for '+sensor.credential_email} type="password" autoComplete="new-password" minLength={12} placeholder={t('New password (12+)')} value={passwords[sensor.sensor_id]||''} onChange={event=>setPasswords(current=>({...current,[sensor.sensor_id]:event.target.value}))}/><button className="secondary" disabled={busy||!(passwords[sensor.sensor_id]||'').length} onClick={()=>void rotate(sensor.sensor_id)}>{t('Rotate')}</button><button className="sensor-stop" disabled={busy} onClick={()=>setRevokeTarget(sensor)}>{t('Revoke')}</button></>:<span>{date(sensor.revoked_at ?? undefined)}</span>}</div></td></tr>)}</tbody></table></div>:<Empty text={t('No sensors have enrolled yet.')}/>}{enrollOpen&&<EnrollModal language={uiLanguage} setError={setError} onClose={()=>setEnrollOpen(false)} onCreated={()=>void load()}/>}{revokeTarget&&<RevokeDialog language={uiLanguage} sensor={revokeTarget as any} setError={setError} onClose={()=>setRevokeTarget(null)} onRevoked={()=>void load()}/>}</details>
}
function DataView({section,user,setError}:{section:Section;user:User;setError:(s:string)=>void}){const [range,setRange]=useState<EventWindow>('all')
 const [priorityFirst,setPriorityFirst]=useState(false)
 const [hidden,setHidden]=useState<string[]>([])
 const [snapshot,setSnapshot]=useState<{total:number,now:number,scope:string}|null>(null)
 const [chartRefreshing,setChartRefreshing]=useState(false)
 // A confirmed empty page can also be refreshed. Row count cannot identify the first read.
 const [listPhase,setListPhase]=useState<'initial'|'refreshing'|'idle'>('initial')
 const resultList=section==='Cases'||section==='Detections'
 const [search,setSearch]=useState('')
 const previousEvents=React.useRef(new Set<unknown>())
 const [arrivals,setArrivals]=useState(new Set<unknown>())
 const generation=React.useRef(0)
 const fetching=React.useRef(false)
 const[listFailed,setListFailed]=useState(false),[items,setItems]=useState<Row[]>([]),[assignees,setAssignees]=useState<Row[]>([]),[fetchLoading,setLoading]=useState(true),[query,setQuery]=useState(''),[selected,setSelected]=useState<Row|null>(null),[typeFilter,setTypeFilter]=useState(''),[severityFilter,setSeverityFilter]=useState(''),[hostFilter,setHostFilter]=useState(''),[sourceFilter,setSourceFilter]=useState(''),[statusFilter,setStatusFilter]=useState(''),[priorityFilter,setPriorityFilter]=useState('');
 // Pause stops polling, so the debounced input alone cannot identify the displayed page.
 const scope=JSON.stringify([hostFilter,range,search.trim(),severityFilter,typeFilter])
 const loading=fetchLoading||(section==='Events'&&query!==search)
 const pendingFilter=section==='Events'&&!loading&&snapshot!==null&&snapshot.scope!==scope
 useEffect(()=>{
  if(section!=='Events')return
  const timer=window.setTimeout(()=>setSearch(query),300)
  return ()=>window.clearTimeout(timer)
 },[query,section])
 const urls:Partial<Record<Section,string>>={Detections:'/detections?page_size=100',Cases:'/cases?page_size=100',Hosts:'/hosts',Sensors:'/ingest/live/sessions?page_size=50',Rules:'/rules',Audit:'/audit-logs?page_size=100',Overview:'',Ingestion:'', 'Network discovery':'',Settings:''};const load=useCallback(async(silent=false)=>{if(silent&&fetching.current)return
 fetching.current=true
 const request=++generation.current
 if(!silent){setLoading(true);if(section==='Events')setSnapshot(null)}
 if(section==='Events')setChartRefreshing(silent)
 if(resultList)setListPhase(phase=>phase==='initial'?'initial':'refreshing')
 try{
  const now=Date.now()
  const path=section==='Events'?eventPath(hostFilter,range,now,{query:search,severity:severityFilter,type:typeFilter}):urls[section]||''
  const d=await api<any>(path)
  if(request!==generation.current)return
  if(section==='Events'){
    if(!isEventPage(d))throw new Error('Invalid event page')
    const rows=uniqueEvents<Row>(d.items)
    setSnapshot({total:d.total,now,scope})
    const ids=rows.map(row=>row.id??row.event_id).filter(id=>id!=null)
    setArrivals(new Set(silent?ids.filter(id=>!previousEvents.current.has(id)):[]))
    previousEvents.current=new Set(ids)
    setItems(rows)
  }else if(resultList){
    const rows=Array.isArray(d)?d:d?.items
    if(!Array.isArray(rows))throw new Error('Invalid list response')
    const ids=new Set<string>()
    for(const row of rows){
      if(!row||typeof row!=='object'||Array.isArray(row)||typeof row.id!=='string'
        ||typeof row.severity!=='string'||typeof row.title!=='string')
        throw new Error('Invalid list row')
      // Compare across the full response without rewriting the IDs used for navigation.
      const id=row.id.trim().toLowerCase()
      if(!id||ids.has(id))throw new Error('Invalid list identity')
      ids.add(id)
    }
    setItems(rows)
  }else setItems(Array.isArray(d)?d:(d.items||[]))
  setListFailed(false)
 }catch(e){
  if(request!==generation.current)return
  if(section==='Events'&&!silent)setItems([])
  if(section==='Events'||section==='Cases'||section==='Detections')setListFailed(true)
  else setError(e instanceof Error?e.message:'Unable to load data')
 }finally{
  if(request===generation.current){
   fetching.current=false;setLoading(false);setChartRefreshing(false)
   if(resultList)setListPhase('idle')
  }
 }},[section,resultList,setError,hostFilter,range,search,section==='Events'?severityFilter:'',typeFilter]);const feed=useFeed(section==='Events',load,listFailed,uiLanguage==='tr',()=>{generation.current++;fetching.current=false;setLoading(false);setChartRefreshing(false)});useEffect(()=>{if(section==='Events')return;void load();if(section!=='Detections'&&section!=='Hosts'&&section!=='Sensors')return;const timer=window.setInterval(()=>void load(true),5000);return()=>window.clearInterval(timer)},[load,section]);useEffect(()=>{if(section!=='Cases'||!user.roles.some(role=>role==='administrator'||role==='analyst'))return;api<Row[]>('/cases/assignees').then(setAssignees).catch(e=>setError(e instanceof Error?e.message:'Unable to load case assignees'))},[section,user.roles,setError]);const info:Partial<Record<Section,[string,string,string]>>={Detections:['DETECTION QUEUE','Detections','Rule matches and model signals with supporting evidence.'],Cases:['INVESTIGATION','Cases','Track ownership, status, notes, and related findings.'],Events:['TELEMETRY','Events','Events from Windows, network, AWS, Azure, and Microsoft Entra. AWS CloudTrail does not include SQL queries. Database audit logs are not connected.'],Hosts:['ENDPOINT ACTIVITY','Hosts','Devices inferred from reported telemetry labels and their recent activity.'],Sensors:['SENSOR HEALTH','Sensors','Heartbeat shows when a sensor last checked in. It does not prove that packets are visible on the selected adapter.'],Rules:['DETECTION CONTENT','Rules','Versioned built-in rules; administrators can enable or disable them.'],Audit:['GOVERNANCE','Audit & system','Read-only activity trail and system status.'],Settings:['PREFERENCES','Settings','Choose how SentinelAI looks and which language it uses.'],Overview:['','',''],Ingestion:['','',''],'Network discovery':['','','']};const[ey,title,desc]=info[section]||['','',''];const needsIndex=section!=='Events' && !!query
 const searchIndex=React.useMemo(()=>!needsIndex ? null :
   items.map(item=>JSON.stringify(item).toLowerCase()),[items,needsIndex])
 const filtered=React.useMemo(()=>{
   const needle=query.toLowerCase()
   const matches=items.filter((x,i)=>(!searchIndex||searchIndex[i].includes(needle))
     &&(!severityFilter||x.severity===severityFilter)
     &&(section!=='Events'||(!typeFilter||x.event_type===typeFilter)&&(!hostFilter||x.host_id===hostFilter)&&(!sourceFilter||eventSourceLabel(x)===sourceFilter))
     &&(section!=='Cases'||(!statusFilter||x.status===statusFilter)&&(!priorityFilter||x.priority===priorityFilter)))
   return section==='Detections'&&priorityFirst?prioritize(matches):matches
 },[items,searchIndex,query,severityFilter,section,typeFilter,hostFilter,sourceFilter,statusFilter,priorityFilter,priorityFirst])
 const tr=uiLanguage==='tr'
 const refreshing=listPhase==='refreshing'
 const detectionExportBlocked=section==='Detections'&&(loading||listPhase!=='idle'||listFailed)
 // Even a confirmed empty page replaces the initial array. A failed first read never does.
 const [initialItems]=useState(items)
 const listScope=()=>{
  const cases=section==='Cases'
  const scope=items.length
   ?(tr?`Yüklenen ${cases?'vakalar':'bulgular'} arasında arama ve filtrelerle eşleşme yok.`
        :`No loaded ${cases?'cases':'findings'} match the current search and filters.`)
   :(tr?`Bu sorguda ${cases?'vaka':'bulgu'} bulunamadı.`
        :`No ${cases?'cases':'findings'} returned for this query.`)
  const pending=loading||refreshing
  const counts=items===initialItems
   ?(tr?'Sayılar kullanılamıyor.':'Counts unavailable.')
   :(pending||listFailed?(tr?'Sayılar önceki yüklemeye ait. ':'Counts are from the previous load. '):'')
    +(tr?`Yüklenen ${items.length} · Eşleşen ${filtered.length}`:`Loaded ${items.length} · Matched ${filtered.length}`)
  return <>
   <p id="list-scope-note" className="field-hint" style={{margin:'8px 15px 4px'}}>
    {tr?'İlk 100 kayda kadar yüklenir. Arama ve filtreler yalnızca yüklenen kayıtlara uygulanır. Sunucu toplamı bilinmiyor.'
       :'Up to the first 100 records are loaded. Search and filters apply only to loaded records. Server total unknown.'}
   </p>
   <div role="status" aria-label={tr?'Liste kapsamı':'List scope'} aria-describedby="list-scope-note"
     aria-atomic="true" aria-busy={refreshing&&!loading}>
    <div style={{margin:'4px 15px 8px'}}>
     {pending&&(refreshing?(tr?'Liste yenileniyor… ':'Refreshing list… '):tr?'Yükleniyor… ':`Loading ${section.toLowerCase()}… `)}
     {counts}
    </div>
    {!pending&&!listFailed&&!filtered.length&&<Empty text={scope+(tr?' Boş sonuç, tehdit olmadığı anlamına gelmez.':' An empty result does not rule out threats.')}/>}
   </div>
  </>
 }
 const pageKey=JSON.stringify([query,severityFilter,typeFilter,hostFilter,sourceFilter,statusFilter,priorityFilter,priorityFirst,range])
 const exportFiltered=()=>{const isEvent=section==='Events';const headers=isEvent?['Source','Event','Event code','Severity','Device','Source IP','Source port','Destination IP','Destination port','Protocol','Program','Parent program','Username','Time']:['Finding','Severity','Kind','Rule','Created','Summary','Source IP','Device'];const rows=filtered.map(item=>isEvent?[eventSourceLabel(item),eventLabel(item.event_type),item.event_type,t(item.severity?.toUpperCase()||''),item.host_id,item.src_ip,item.src_port,item.dst_ip,item.dst_port,item.attributes?.protocol,item.attributes?.process_name,item.attributes?.parent_process_name,item.attributes?.username,date(item.event_time)]:[item.title,t(item.severity?.toUpperCase()||''),item.detector_kind,item.rule_id,date(item.created_at),item.summary,item.evidence?.src_ip,item.evidence?.host_id]);const cell=(value:unknown)=>`"${safeCell(value).replace(/"/g,'""')}"`;const csv='\ufeff'+[headers.map(t),...rows].map(row=>row.map(cell).join(',')).join('\r\n');const url=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'}));const link=document.createElement('a');link.href=url;link.download=`sentinelai-${section.toLowerCase()}-${new Date().toISOString().slice(0,10)}.csv`;link.click();URL.revokeObjectURL(url)};const mutate=user.roles.includes('administrator')||user.roles.includes('analyst');const canManageRules=user.roles.includes('administrator');async function exportReport(){try{const blob=await download('/reports/summary?format=csv');const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='sentinelai-summary.csv';a.click();URL.revokeObjectURL(a.href)}catch(x){setError(x instanceof Error?x.message:'Export failed')}}return <div className="content"><Heading eyebrow={ey} title={title} desc={desc} action={section==='Audit'?<button className="secondary" onClick={()=>void exportReport()}><ArrowDownToLine size={15}/> {t('Export summary')}</button>:undefined}/>{section==='Audit'&&user.roles.some(role=>role==='administrator'||role==='auditor')&&<SignInSecurity language={uiLanguage} setError={setError} apiRequest={api}/>}{section==='Audit'&&user.roles.some(role=>role==='administrator'||role==='auditor')&&<AuditIntegrity language={uiLanguage} setError={setError} apiRequest={api}/>}{section==='Audit'&&user.roles.includes('administrator')&&<AuditSinks language={uiLanguage} setError={setError}/>}<section className="panel data-panel"><div className="toolbar"><div className="toolbar-filters"><div className="search"><Search size={15}/><input aria-label={t(`Search ${section.toLowerCase()}…`)} placeholder={t(`Search ${section.toLowerCase()}…`)} value={query} maxLength={section==='Events'?200:undefined} onChange={x=>setQuery(x.target.value)}/></div>{(section==='Events'||section==='Detections'||section==='Cases')&&<div className="filter-selects">{(section==='Events'||section==='Detections')&&<select aria-label={t('Filter by severity')} value={severityFilter} onChange={e=>setSeverityFilter(e.target.value)}><option value="">{t('All severities')}</option>{['informational','low','medium','high','critical'].map(level=><option key={level} value={level}>{t(level.toUpperCase())}</option>)}</select>}{section==='Cases'&&<><select aria-label={t('Filter by status')} value={statusFilter} onChange={e=>setStatusFilter(e.target.value)}><option value="">{t('All statuses')}</option>{['new','investigating','resolved','false-positive'].map(status=><option key={status} value={status}>{t(status)}</option>)}</select><select aria-label={t('Filter by priority')} value={priorityFilter} onChange={e=>setPriorityFilter(e.target.value)}><option value="">{t('All priorities')}</option>{['p1','p2','p3','p4'].map(priority=><option key={priority} value={priority}>{priority.toUpperCase()}</option>)}</select></>}{section==='Events'&&<><select aria-label={t('Filter by source')} value={sourceFilter} onChange={e=>setSourceFilter(e.target.value)}><option value=''>{t('All sources')}</option>{['Windows endpoint','Network','AWS CloudTrail','Azure Activity','Microsoft Entra','Imported telemetry'].map(source=><option key={source} value={source}>{t(source)}</option>)}</select><select aria-label={t('Filter by event type')} value={typeFilter} onChange={e=>setTypeFilter(e.target.value)}><option value="">{t('All event types')}</option>{[...new Set([typeFilter,...items.map(item=>item.event_type)].filter(Boolean))].sort().map(type=><option key={type} value={type}>{eventLabel(type)}</option>)}</select><select aria-label={t('Filter by device')} value={hostFilter} onChange={e=>setHostFilter(e.target.value)}><option value="">{t('All devices')}</option>{[...new Set([hostFilter,...items.map(item=>item.host_id)].filter(Boolean))].sort().map(host=><option key={host} value={host}>{host}</option>)}</select>
 <select aria-label={uiLanguage==='tr'?'Zaman aralığı':'Time range'} value={range} onChange={e=>setRange(e.target.value as EventWindow)}>
  <option value="all">{uiLanguage==='tr'?'Tüm zamanlar':'All time'}</option>
  <option value="1h">{uiLanguage==='tr'?'Son 1 saat':'Last hour'}</option>
  <option value="24h">{uiLanguage==='tr'?'Son 24 saat':'Last 24 hours'}</option>
  <option value="7d">{uiLanguage==='tr'?'Son 7 gün':'Last 7 days'}</option>
 </select></>}</div>}</div><div className="toolbar-actions">
 {section==='Detections'&&<label>
   {uiLanguage==='tr'?'Yüklü bulguların sırası':'Loaded finding order'}
   <select value={priorityFirst?'priority':'default'} onChange={e=>setPriorityFirst(e.target.value==='priority')}>
     <option value="default">{uiLanguage==='tr'?'Varsayılan':'Default'}</option>
     <option value="priority">{uiLanguage==='tr'?'Önce önem, sonra en yeni':'Severity, then newest'}</option>
   </select>
 </label>}{(section==='Events'||section==='Detections')&&<button className="secondary export-csv" onClick={exportFiltered}
   aria-describedby={section==='Detections'?'detection-csv-scope':undefined}
   disabled={!filtered.length||detectionExportBlocked||(section==='Events'&&(loading||pendingFilter||listFailed||!snapshot))}><ArrowDownToLine size={14}/>{t('Export CSV')}</button>}<button className="icon-button" aria-label={t('Refresh')} onClick={()=>void load()}><RefreshCw size={16}/></button></div></div>
 {resultList&&listScope()}
 {section==='Detections'&&<p id="detection-csv-scope" className="field-hint" style={{margin:'8px 15px'}}>
  {tr?'CSV yalnızca yüklenen ve filtrelerle eşleşen satırları içerir. Yenileme sürerken veya başarısız olursa eski satırlar dışa aktarılamaz.'
     :'CSV includes only loaded rows that match the filters. Previous rows cannot be exported during a refresh or after a failed refresh.'}
 </p>} {feed} {section==='Events'&&!pendingFilter&&<Investigation key={JSON.stringify(["investigation",user.organization_id,user.id])} loading={loading} failed={listFailed} rows={loading||listFailed?[]:filtered} tr={uiLanguage==='tr'} inspect={setSelected}/>} {section==='Events'&&<EventViews
   key={JSON.stringify([user.organization_id,user.id])}
   storageKey={'sentinel.views.v1.'+JSON.stringify([user.organization_id,user.id])}
   language={uiLanguage} columns={columns('Events')}
   view={{host:hostFilter,query,range,severity:severityFilter,type:typeFilter,source:sourceFilter,hidden}}
   apply={v=>{
     setHostFilter(v.host);setRange(v.range);setQuery(v.query);setSearch(v.query)
     setSeverityFilter(v.severity);setTypeFilter(v.type);setSourceFilter(v.source);setHidden(v.hidden)
   }}
   chartState={pendingFilter?'pending':loading?'loading':!snapshot?(listFailed?'error':'loading'):listFailed?'stale':chartRefreshing?'refreshing':'ready'}
   now={snapshot?.now??0} total={snapshot?.total??0} times={filtered.map(item=>Date.parse(item.event_time))}
 />}{!pendingFilter&&!loading&&listFailed&&(section==='Events'||section==='Cases'||section==='Detections')&&<p role="alert" className="field-error">
  {uiLanguage==='tr'?'Liste güncellenemedi. Yenile düğmesiyle tekrar deneyin.':'Could not update the list. Use Refresh to try again.'}
  {resultList&&filtered.length>0&&(tr?' Son doğrulanan satırlar gösteriliyor.':' Last confirmed rows are shown.')}
 </p>}{!pendingFilter&&!loading&&!listFailed&&(section==="Events"||section==="Cases")&&<Board key={section} rows={filtered} events={section==="Events"} tr={uiLanguage==="tr"} roles={user.roles} actor={user.id} inspect={setSelected}/>}
 {pendingFilter||(resultList&&!filtered.length)?null:loading&&!resultList?<div role="status" className="loading-lines">
   {tr?'Yükleniyor…':`Loading ${section.toLowerCase()}…`}
  </div>:listFailed&&!filtered.length&&section==='Events'?null:!filtered.length
   ?<Empty text={`No ${section.toLowerCase()} found.`}/>
   :<PagedRows key={pageKey} items={filtered} language={uiLanguage}
     manualRefresh={resultList?(loading?'pending':'idle'):undefined}>{visible=><div className="table-wrap" aria-busy={resultList?refreshing:undefined}><table><thead><tr>{columns(section).filter(c=>!hidden.includes(c)).map(x=><th key={x} title={section==='Events'&&x==='CONNECTION STARTED BY'?t('The device or address where the connection began.'):section==='Events'&&x==='CONTACTED ADDRESS'?t('The address the device tried to reach.'):undefined}>{t(x)}</th>)}</tr></thead><tbody>{visible.map((r,i)=><tr className="clickable" data-arrival={section==="Events"&&arrivals.has(r.id??r.event_id)||undefined} key={r.id??r.event_id??i} tabIndex={section==='Events'&&hidden.includes('WHAT HAPPENED')?0:undefined} onKeyDown={event=>{if(section==='Events'&&hidden.includes('WHAT HAPPENED')&&event.target===event.currentTarget&&(event.key==='Enter'||event.key===' ')){event.preventDefault();setSelected(r)}}} onClick={event=>{
  if(section==='Events'){const trigger=event.currentTarget.querySelector<HTMLButtonElement>('[data-event-trigger]');(trigger??event.currentTarget).focus()}
  if(section==='Rules')event.currentTarget.querySelector<HTMLButtonElement>('[data-preview]')?.focus()
  if(section==='Cases')event.currentTarget.querySelector<HTMLButtonElement>('[data-case-trigger]')?.focus()
  if(section!=='Detections'){setSelected(r);return}
  event.currentTarget.querySelector<HTMLButtonElement>('[data-finding-trigger]')?.focus()
  window.location.hash=hashForDetection(r.id)
 }}>{cells(section,r,mutate,assignees,async patch=>{try{await api(`/cases/${r.id}`,{method:'PATCH',body:JSON.stringify(patch)});await load()}catch(x){setError(x instanceof Error?x.message:'Update failed')}},hidden)}</tr>)}</tbody></table></div>}</PagedRows>}</section>{section==='Rules'&&<div className="disclaimer"><BookOpen size={16}/><span>{t('Rule descriptions and thresholds are lab defaults. Review impact before changing rule state.')}</span></div>}{selected&&(section==='Rules'?<RulePreview key={selected.id} rule={selected as Rule} language={uiLanguage} canManage={canManageRules} close={()=>setSelected(null)} refresh={()=>void load(true)}/>:section==='Cases'?<CaseDetail caseRow={selected} canMutate={mutate} isAdmin={user.roles.includes('administrator')} actorId={user.id} assignees={assignees} close={()=>setSelected(null)} setError={setError} onPrioritySaved={(id,priority,updated_at)=>setItems(rows=>rows.map(row=>row.id===id?{...row,priority,updated_at}:row))}/>:section==='Events'?<EventDetail event={selected} close={()=>setSelected(null)}/>:section==='Hosts'?<HostDetail hostRow={selected} canMutate={mutate} close={()=>setSelected(null)}/>:<Drawer title={selected.title||selected.action||selected.event_type||selected.rule_id||t(section)} eyebrow={t('RECORD DETAIL')} closeLabel={t('Close')} onClose={()=>setSelected(null)}><pre translate="no">{JSON.stringify(selected,null,2)}</pre></Drawer>)}</div>}
function HostDetail({hostRow,canMutate,close}:{hostRow:Row;canMutate:boolean;close:()=>void}){
  const[data,setData]=useState<Row|null>(null),[error,setError]=useState(''),[selectedEvent,setSelectedEvent]=useState<Row|null>(null),[selectedFinding,setSelectedFinding]=useState<Row|null>(null)
  useEffect(()=>{
    let active=true,issued=0,applied=0
    const load=()=>{
      const request=++issued
      // A pending poll must not starve a slow read. Only a newer result supersedes it.
      const accept=()=>{
        if(!active||request<=applied)return false
        applied=request
        return true
      }
      return api<Row>(`/hosts/${encodeURIComponent(hostRow.host_id)}`).then(value=>{
        if(!accept())return
        setData(value)
        setError('')
      }).catch(e=>{
        if(accept())setError(e instanceof Error?e.message:'Unable to load host activity')
      })
    }
    void load()
    const timer=window.setInterval(()=>void load(),5000)
    return()=>{active=false;window.clearInterval(timer)}
  },[hostRow.host_id])
  const describe=(event:Row)=>event.event_type==='process.start'?`${event.attributes?.process_name||'Program'} ← ${event.attributes?.parent_process_name||'unknown parent'}`:event.event_type?.startsWith('auth.')?`${event.attributes?.username||'Account unavailable'} · ${event.attributes?.outcome||event.event_type}`:`${event.src_ip||'—'} → ${event.dst_ip||'—'}${event.dst_port?` port ${event.dst_port}`:''}`
  return <div className="backdrop" onClick={close}><section className="detail host-detail" onClick={e=>e.stopPropagation()}><div className="panel-head"><div><div className="eyebrow">{t('HOST ACTIVITY')}</div><h2>{data?.host_id||hostRow.host_id}</h2><p>{t('Telemetry-reported device label')}</p></div><button className="icon-button" onClick={close} aria-label={t('Close')}><X size={18}/></button></div>{error?<Empty text={error}/>:!data?<Empty text={t('Loading host activity…')}/>:<div className="host-detail-body"><div className="event-info-grid"><div className="event-info-item"><small>{t('First seen')}</small><b>{date(data.first_seen)}</b></div><div className="event-info-item"><small>{t('Last seen')}</small><b>{date(data.last_seen)}</b></div><div className="event-info-item"><small>{t('Total events')}</small><b>{data.event_count}</b></div><div className="event-info-item"><small>{t('Recent telemetry')}</small><b>{telemetryRecent(data.last_seen)?'Received within 2 minutes':'No data in the last 2 minutes'}</b></div><div className="event-info-item"><small>{t('Event types')}</small><b>{eventTypeSummary(data.event_types||{})}</b></div></div><aside className="case-guidance">{data.identity_note}</aside><section className="case-section"><h3>{t('Recent activity')} <span>{data.recent_events?.length||0}</span></h3>{data.recent_events?.length?<div className="evidence-event-list">{data.recent_events.map((event:Row)=><article className="evidence-event host-evidence-click" key={event.id} role="button" tabIndex={0} title={t('Open event details')} onClick={()=>setSelectedEvent(event)} onKeyDown={e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();setSelectedEvent(event)}}}><div><b>{eventLabel(event.event_type)}</b><small>{event.event_type} · {date(event.event_time)}</small></div><p>{describe(event)}</p></article>)}</div>:<Empty text={t('No recent events.')}/>}</section><section className="case-section"><h3>{t('Related detections')} <span>{data.detections?.length||0}</span></h3>{data.detections?.length?data.detections.map((finding:Row)=><article className="related-case host-evidence-click" key={finding.id} role="button" tabIndex={0} title={t('Open detection evidence')} onClick={()=>setSelectedFinding(finding)} onKeyDown={e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();setSelectedFinding(finding)}}}><div><b>{finding.title}</b><small>{finding.status} · {date(finding.created_at)}</small></div><span className={cls(finding.severity)}>{finding.severity}</span></article>):<Empty text={t('No detections linked to this host yet.')}/>}</section></div>}</section>{selectedEvent&&<EventDetail event={selectedEvent} close={()=>setSelectedEvent(null)}/>}{selectedFinding&&<DetectionDetail finding={selectedFinding} canMutate={canMutate} close={()=>setSelectedFinding(null)}/>}</div>
}
function DetectionDetail({finding,canMutate,close}:{finding:Row;canMutate:boolean;close:()=>void}){
  const[data,setData]=useState<Row|null>(null),[error,setError]=useState(''),[creatingCase,setCreatingCase]=useState(false),[caseCreated,setCaseCreated]=useState(false)
  useEffect(()=>{let active=true;api<Row>(`/detections/${finding.id}`).then(value=>{if(active)setData(value)}).catch(e=>{if(active)setError(e instanceof Error?e.message:'Unable to load finding details')});return()=>{active=false}},[finding.id])
  const evidence=data?.evidence||{}
  async function createCase(){if(!data||creatingCase)return;setCreatingCase(true);try{const created=await api<Row>('/cases',{method:'POST',body:JSON.stringify({title:data.title,severity:data.severity,priority:data.severity==='critical'?'p1':data.severity==='high'?'p2':'p3',detection_ids:[data.id]})});setData(current=>current?{...current,related_cases:[...(current.related_cases||[]),{id:created.id,title:created.title,status:created.status,priority:created.priority,severity:created.severity}]}:current);setCaseCreated(true)}catch(e){setError(e instanceof Error?e.message:'Unable to open an investigation case')}finally{setCreatingCase(false)}}
  const describeEvent=(event:Row)=>event.event_type==='process.start'?`${event.attributes?.process_name||'Process'} ← ${event.attributes?.parent_process_name||'unknown parent'}`:event.event_type==='auth.success'||event.event_type==='auth.failure'?`${event.attributes?.username||'Account unavailable'} · ${event.attributes?.outcome||event.event_type}`:`${event.src_ip||'—'} → ${event.dst_ip||'—'}${event.dst_port?` port ${event.dst_port}`:''}`
  return <div className="backdrop" onClick={close}><section className="detail detection-detail" onClick={e=>e.stopPropagation()}><div className="panel-head"><div><div className="eyebrow">{t('DETECTION REVIEW')}</div><h2>{data?.title||finding.title}</h2><p>{data?.rule_id||finding.rule_id||data?.detector_kind||finding.detector_kind} · {date(data?.created_at||finding.created_at)}</p></div><button className="icon-button" onClick={close} aria-label={t('Close')}><X size={18}/></button></div>{error?<Empty text={error}/>:!data?<Empty text={t('Loading finding evidence…')}/>:<div className="detection-detail-body"><div className="detection-summary"><span className={cls(data.severity)}>{data.severity}</span><span className="status">{data.status||'open'}</span><p>{data.summary||'No summary was provided.'}</p><b>{t('Review signal only; confirm the linked evidence before drawing conclusions.')}</b></div><section className="case-section"><h3>{t('Why it matched')}</h3><div className="event-info-grid">{evidence.src_ip&&<div className="event-info-item"><small>{t('Source IP')}</small><b>{evidence.src_ip}</b></div>}{evidence.group_key&&<div className="event-info-item"><small>{t('Grouped by')}</small><b>{evidence.group_key}</b></div>}{evidence.count!==undefined&&<div className="event-info-item"><small>{t('Matching events')}</small><b>{evidence.count} / {evidence.threshold??'—'}</b></div>}{evidence.window_seconds&&<div className="event-info-item"><small>{t('Time window')}</small><b>{evidence.window_seconds} {t('seconds')}</b></div>}{evidence.sample_types?.length>0&&<div className="event-info-item"><small>{t('Event types')}</small><b>{evidence.sample_types.map(eventLabel).join(', ')}</b></div>}</div><details className="event-raw"><summary>{t('Full detection evidence')}</summary><pre>{JSON.stringify(evidence,null,2)}</pre></details></section><section className="case-section"><h3>{t('Evidence events')} <span>{data.evidence_events?.length||0}</span></h3>{data.evidence_events?.length?<div className="evidence-event-list">{data.evidence_events.map((event:Row)=><article className="evidence-event" key={event.id}><div><b>{eventLabel(event.event_type)}</b><small>{event.event_type} · {date(event.event_time)} · {event.host_id||'Unknown device'}</small></div><p>{describeEvent(event)}</p></article>)}</div>:<Empty text={t('This finding has no linked event records.')}/>}</section><section className="case-section"><div className="section-title-row"><h3>{t('Investigation cases')} <span>{data.related_cases?.length||0}</span></h3>{canMutate&&data.related_cases?.length===0&&<button className="primary" disabled={creatingCase} onClick={()=>void createCase()}>{creatingCase?t('Creating case…'):t('Open investigation case')}</button>}{caseCreated&&<span role="status" className="case-created-status">{t('Case created and linked')}</span>}</div>{data.related_cases?.length?data.related_cases.map((item:Row)=><article className="related-case" key={item.id}><div><b>{item.title}</b><small>{t(item.status)} · {item.priority?.toUpperCase()}</small></div><span className={cls(item.severity)}>{t(item.severity?.toUpperCase()||'')}</span></article>):<Empty text={t('No case is linked to this finding yet.')}/>}</section>{data.mitre?.length>0&&<section className="case-section"><h3>{t('ATT&CK context')}</h3><div className="mitre-list">{data.mitre.map((item:Row,i:number)=><div key={`${item.technique_id||item.tactic}-${i}`}><b>{item.tactic}</b><span>{item.technique_id}</span><p>{item.justification}</p></div>)}</div><small className="muted">{data.attribution_note}</small></section>}</div>}</section></div>
}
function EventDetail({event,close}:{event:Row;close:()=>void}){
 const titleId=React.useId(), panelRef=useRef<HTMLElement>(null), closeRef=useRef(close)
 useLayoutEffect(()=>{closeRef.current=close},[close])
 useLayoutEffect(()=>{
  const previous=document.activeElement
  const panel=panelRef.current
  if(!panel)return
  const available=()=>Array.from(panel.querySelectorAll<HTMLElement>('button:not([disabled]),a[href],input:not([disabled]),select:not([disabled]),textarea:not([disabled]),summary,[tabindex]:not([tabindex="-1"])')).filter(element=>{
   if(element.closest('[hidden], [inert]'))return false
   const closed=element.closest('details:not([open])')
   return !closed||element===closed.querySelector('summary')
  })
  const first=()=>available()[0]??panel
  first().focus()
  const keydown=(e:KeyboardEvent)=>{
   if(e.key==='Escape'){e.preventDefault();e.stopPropagation();closeRef.current();return}
   if(e.key!=='Tab')return
   const items=available(), start=items[0]??panel, end=items[items.length-1]??panel
   const active=document.activeElement
   if(!items.length||!panel.contains(active)||(e.shiftKey&&active===start)||(!e.shiftKey&&active===end)){
    e.preventDefault();(e.shiftKey?end:start).focus()
   }
  }
  const focusin=(e:FocusEvent)=>{if(e.target instanceof Node&&!panel.contains(e.target))first().focus()}
  document.addEventListener('keydown',keydown,true)
  document.addEventListener('focusin',focusin)
  return ()=>{
   document.removeEventListener('keydown',keydown,true)
   document.removeEventListener('focusin',focusin)
   if(previous instanceof HTMLElement&&previous.isConnected)previous.focus()
  }
 },[])
 const a=event.attributes||{}
 const processLabel=typeof a.process_name==='string'?a.process_name.split(/[\\/]/).pop():null
 const parentLabel=typeof a.parent_process_name==='string'?a.parent_process_name.split(/[\\/]/).pop():null
 const title=t(eventLabel(event.event_type))
 const item=(label:string,value:unknown)=><div className="event-info-item" key={label}><small>{t(label)}</small><b>{value===null||value===undefined||value===''?'—':String(value)}</b></div>
 const application=a.application||a.service||processLabel||t('Not included in this event')
 return <div className="backdrop" onClick={close}><section className="detail event-detail" role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1} ref={panelRef} onClick={e=>e.stopPropagation()}><div className="panel-head"><div><div className="eyebrow">{t('EVENT DETAILS')}</div><h2 id={titleId}>{title}</h2><p>{t('Source')}: {t(eventSourceLabel(event))} · {t('Device')}: {event.host_id||t('Unknown device')} · {date(event.event_time)}</p></div><button className="icon-button" onClick={close} aria-label={t('Close')}><X size={18}/></button></div><div className="event-detail-body">{event.event_type==='process.start'?<><div className="process-hero"><small>{t('PROGRAM')}</small><h3>{processLabel||t('Unknown program')}</h3><p>{t('This program was started on the device.')}</p></div><div className="event-info-grid">{item('Started by program',parentLabel||t('Not available'))}{item('Device',event.host_id)}{item('Time',date(event.event_time))}</div>{typeof a.process_name==='string'&&a.process_name&&<details className="event-raw"><summary>{t('Show technical file details')}</summary><div className="event-info-grid">{item('Program file path',a.process_name)}{item('Process ID',a.process_id)}{item('Parent process ID',a.parent_process_id)}{item('Windows event code',a.windows_event_id)}</div></details>}</>:event.event_type?.startsWith('auth.')?<><div className="event-explainer"><b>{t('Sign-in activity')}</b><p>{t('This record shows an account sign-in result reported by the device.')}</p></div><div className="event-info-grid">{item('Account',a.username||t('Not available'))}{item('Result',t(a.outcome||eventLabel(event.event_type)))}{item('Device',event.host_id)}{item('Network address (if provided)',event.src_ip)}{item('Sign-in type',a.logon_type||t('Not available'))}{item('Time',date(event.event_time))}</div>{(a.activity||a.windows_event_id)&&<details className="event-raw"><summary>{t('Show additional technical details')}</summary><div className="event-info-grid">{item('Activity',a.activity)}{item('Windows event code',a.windows_event_id)}</div></details>}</>:event.event_type==='net.conn'?<><div className="event-explainer"><b>{t('A device made a network connection')}</b><p>{t('The source is where the connection began. The destination is the address it tried to reach. A program name may not be available in network-only records.')}</p></div><div className="event-info-grid">{item('Connection started by · source',`${event.host_id||t('Unknown device')} · ${event.src_ip||t('Not available')}`)}{item('Contacted address · destination',event.dst_ip||t('Not available'))}{item('Program or service (if reported)',application)}{item('Target port',event.dst_port?`${event.dst_port} · ${t('Port on the contacted device')}`:t('Not available'))}{item('Connection type',String(a.protocol||t('Not available')).toUpperCase())}{item('Time',date(event.event_time))}</div></>:<><div className="event-explainer"><b>{title}</b><p>{t('Details reported for this activity are shown below. Additional fields are available in the technical record.')}</p></div><div className="event-info-grid">{item('Device',event.host_id)}{item('Time',date(event.event_time))}{item('Severity',t(event.severity?.toUpperCase()||''))}</div></>}<details className="event-raw"><summary>{t('Show technical event record')}</summary><pre>{JSON.stringify(event,null,2)}</pre></details></div></section></div>
}
export function CaseDetail({caseRow,canMutate,isAdmin,actorId,assignees,close,setError,onPrioritySaved}:{caseRow:Row;canMutate:boolean;isAdmin:boolean;actorId:string;assignees:Row[];close:()=>void;setError:(s:string)=>void;onPrioritySaved?:(id:string,priority:string,updatedAt:string)=>void}){
  const[data,setData]=useState<Row|null>(null),[note,setNote]=useState(''),[saving,setSaving]=useState(false),[responseType,setResponseType]=useState('simulate_host_isolation'),[responseTarget,setResponseTarget]=useState(''),[responseRationale,setResponseRationale]=useState(''),[responseSensor,setResponseSensor]=useState(''),[responseMinutes,setResponseMinutes]=useState(60)
  const [loadFailed,setLoadFailed]=useState(false),[readPending,setReadPending]=useState(true)
  const [priorityFeedback,setPriorityFeedback]=useState<{kind:'saving'|'saved'}|{kind:'error';detail?:string;readGeneration:number}|null>(null)
  const priorityPending=useRef(false),prioritySelect=useRef<HTMLSelectElement>(null),restorePriorityFocus=useRef(false)
  // Each mounted case owns its requests. A new case (including A -> B -> A) or unmount
  // retires the previous owner before its pending promises can affect the current drawer.
  const requests=useRef<{id:string;generation:number}|null>(null)
  useLayoutEffect(()=>{
    const owner={id:caseRow.id as string,generation:0}
    requests.current=owner
    setData(null);setLoadFailed(false);setReadPending(true);setPriorityFeedback(null);setSaving(false)
    priorityPending.current=false;restorePriorityFocus.current=false
    return ()=>{if(requests.current===owner)requests.current=null}
  },[caseRow.id])
  useEffect(()=>{
    if(!saving&&restorePriorityFocus.current){
      restorePriorityFocus.current=false
      // A temporarily disabled native select may lose focus. Don't steal it from another control.
      if(document.activeElement===document.body)prioritySelect.current?.focus()
    }
  },[saving])
  const load=useCallback(async()=>{
    const owner=requests.current
    if(!owner||owner.id!==caseRow.id)return
    const generation=++owner.generation
    const current=()=>requests.current===owner&&owner.generation===generation
    setReadPending(true)
    try{
      const result=await api<Row>(`/cases/${owner.id}`)
      if(!current())return
      if(!result||result.id!==owner.id)throw Error('Invalid case ID')
      setData(result)
      setLoadFailed(false)
      // A fresh read reconciles the view, not the outcome of an older unconfirmed write.
      // A read begun before an error must not silently erase that error.
      setPriorityFeedback(feedback=>feedback?.kind==='saving'||(feedback?.kind==='error'&&generation<=feedback.readGeneration)?feedback:null)
    }catch{if(current())setLoadFailed(true)}
    finally{if(current())setReadPending(false)}
  },[caseRow.id])
  useEffect(()=>{void load()},[load])
  async function updatePriority(priority:string){
    const owner=requests.current
    if(!owner||owner.id!==caseRow.id||!canMutate||saving||priorityPending.current||!data||data.id!==owner.id||priority===data.priority||!['p1','p2','p3','p4'].includes(priority))return
    priorityPending.current=true
    restorePriorityFocus.current=document.activeElement===prioritySelect.current
    setSaving(true);setPriorityFeedback({kind:'saving'})
    try{
      const result=await api<unknown>(`/cases/${owner.id}`,{method:'PATCH',body:JSON.stringify({priority})})
      if(requests.current!==owner)return
      // PATCH returns the updated case, not a bare success flag. Only consume an acknowledgement
      // for this case and exact requested value; malformed/lost responses leave the prior view.
      const ack=result as {id?:unknown;priority?:unknown;updated_at?:unknown}|null|undefined
      if(!ack||ack.id!==owner.id||ack.priority!==priority||typeof ack.updated_at!=='string'||!Number.isFinite(Date.parse(ack.updated_at))){
        throw Error(uiLanguage==='tr'?'Geçersiz işlem onayı.':'Invalid update acknowledgement.')
      }
      const updatedAt=ack.updated_at
      // Only a valid acknowledgement supersedes reads begun before the confirmed write.
      // Clear an older GET error as well; a GET started after this ACK still behaves normally.
      ++owner.generation
      setReadPending(false)
      setLoadFailed(false)
      setData(previous=>previous?.id===owner.id?{...previous,priority,updated_at:updatedAt}:previous)
      onPrioritySaved?.(owner.id,priority,updatedAt)
      setPriorityFeedback({kind:'saved'})
    }catch(error){
      if(requests.current===owner)setPriorityFeedback({kind:'error',readGeneration:owner.generation,detail:error instanceof Error?error.message:undefined})
    }finally{
      if(requests.current===owner){priorityPending.current=false;setSaving(false)}
    }
  }
  async function updateCase(patch:Row){setSaving(true);try{await api(`/cases/${caseRow.id}`,{method:'PATCH',body:JSON.stringify(patch)});await load()}catch(e){setError(e instanceof Error?e.message:'Unable to update case')}finally{setSaving(false)}}
  async function addNote(e:React.FormEvent){e.preventDefault();if(!note.trim())return;setSaving(true);try{await api(`/cases/${caseRow.id}/comments`,{method:'POST',body:JSON.stringify({body:note.trim()})});setNote('');await load()}catch(e){setError(e instanceof Error?e.message:'Unable to add note')}finally{setSaving(false)}}
  async function proposeResponse(e:React.FormEvent){e.preventDefault();const effectiveTarget=responseType==='isolate_host'?'sensor host':responseTarget.trim();if(!effectiveTarget||responseRationale.trim().length<10)return;setSaving(true);try{await api(`/cases/${caseRow.id}/responses`,{method:'POST',body:JSON.stringify({action_type:responseType,target:effectiveTarget,rationale:responseRationale.trim(),...(EXECUTED_ACTIONS[responseType]?{sensor_id:responseSensor,duration_minutes:responseMinutes}:{})})});setResponseTarget('');setResponseRationale('');await load()}catch(e){setError(e instanceof Error?e.message:'Unable to propose response')}finally{setSaving(false)}}
  async function transitionResponse(responseId:string,step:'approve'|'reject'|'simulate'|'unblock'|'cancel'|'rollback'){setSaving(true);try{await api(`/cases/${caseRow.id}/responses/${responseId}/${step}`,{method:'POST'});await load()}catch(e){setError(e instanceof Error?e.message:'Unable to update response')}finally{setSaving(false)}}
  const detailRecord=(value:unknown):value is Row=>!!value&&typeof value==='object'&&!Array.isArray(value)
  const detailText=(value:unknown)=>value==null||typeof value==='string'
  const detailId=(value:unknown)=>typeof value==='string'&&value.trim().length>0
  const detailEvent=(row:unknown)=>detailRecord(row)&&detailId(row.id)&&['event_type','event_time','host_id','src_ip','dst_ip'].every(key=>detailText(row[key]))&&['src_port','dst_port'].every(key=>detailText(row[key])||typeof row[key]==='number')
  const historyRows=Array.isArray(data?.history)&&data.history.every((row:unknown)=>detailRecord(row)&&detailId(row.id)&&typeof row.to_status==='string'&&row.to_status.trim().length>0&&detailText(row.from_status))?data.history:null
  const findingRows=Array.isArray(data?.detections)&&data.detections.every((row:unknown)=>detailRecord(row)&&detailId(row.id)&&typeof row.title==='string'&&typeof row.severity==='string'&&detailText(row.rule_id)&&detailText(row.summary)&&(row.events==null||(Array.isArray(row.events)&&row.events.every(detailEvent))))?data.detections:null
  return <Drawer title={data?.title||caseRow.title} eyebrow={t('CASE INVESTIGATION')} closeLabel={t('Close')} onClose={close} width={860}><p className="muted-note">{data?.correlation_reason||caseRow.correlation_reason||'Analyst investigation'}</p><div role="status" aria-live="polite" aria-atomic="true">{readPending?(data?(uiLanguage==='tr'?'Vaka bilgileri yenileniyor. Son alınan vaka bilgileri gösteriliyor.':'Refreshing case details. Last available case details are shown.'):t('Loading case evidence…')):data&&!loadFailed?(uiLanguage==='tr'?'Vaka bilgileri yüklendi.':'Case details loaded.'):null}</div>{loadFailed&&(!readPending||data)&&<div className="field-error">
    <div role="alert">
      <p>{data?(uiLanguage==='tr'?'Vaka bilgileri yenilenemedi. Son alınan vaka bilgileri gösteriliyor.':'Could not refresh case details. Last available case details are shown.'):(uiLanguage==='tr'?'Vaka bilgileri alınamadı.':'Could not load case details.')}</p>
      <p>{uiLanguage==='tr'?'Erişim veya hizmetle ilgili bir sorun olabilir. Sorun sürerse yöneticinize danışın.'
        :'There may be an access or service issue. If it persists, contact your administrator.'}</p>
    </div>
    <div style={{display:'flex',flexWrap:'wrap',gap:8}}>
      <button type="button" className="secondary" onClick={event=>{event.currentTarget.closest('[role="dialog"]')?.querySelector<HTMLButtonElement>('.drawer-head button')?.focus();void load()}}>{t('Refresh')}</button>
      <button type="button" className="secondary" onClick={close}>{uiLanguage==='tr'?'Vakalar listesine dön':'Return to cases'}</button>
    </div>
  </div>}{!data?null:<div className="case-detail-body"><div className="case-controls"><span className={cls(data.severity)}>{t(data.severity?.toUpperCase()||'')} {t('severity')}</span><label>{t('Case status')}<select className="inline-select" disabled={!canMutate||saving} value={data.status} onChange={e=>void updateCase({status:e.target.value})}><option value="new">{t('New')}</option><option value="investigating">{t('Investigating')}</option><option value="resolved">{t('Resolved')}</option><option value="false-positive">{t('False positive')}</option></select></label><label>{t('Case priority')}<select ref={prioritySelect} className="inline-select" disabled={!canMutate||saving} value={data.priority} onChange={e=>void updatePriority(e.target.value)}>{['p1','p2','p3','p4'].map(priority=><option key={priority} value={priority}>{priority.toUpperCase()}</option>)}</select></label><label>{t('Assignee')}<select className="inline-select" disabled={!canMutate||saving||!assignees.length} value={data.assigned_to||''} onChange={e=>void updateCase({assigned_to:e.target.value||null})}><option value="">{t('Unassigned')}</option>{assignees.map(person=><option key={person.id} value={person.id}>{person.full_name||person.email}</option>)}</select></label><small>{t('Updated')} {date(data.updated_at)}</small></div><div role="status" aria-live="polite" aria-atomic="true">{priorityFeedback?.kind==='saving'?(uiLanguage==='tr'?'Öncelik kaydediliyor…':'Saving priority…'):priorityFeedback?.kind==='saved'?(uiLanguage==='tr'?'Öncelik kaydedildi.':'Priority saved.'):null}</div>{priorityFeedback?.kind==='error'&&<p role="alert" className="field-error">{uiLanguage==='tr'?'Öncelik değişikliği doğrulanamadı. Son alınan vaka bilgileri gösteriliyor.':'Priority change not confirmed. Last available case details are shown.'} {priorityFeedback.detail}</p>}{findingRows!==null&&<><Timeline events={uniqueEvents(findingRows.flatMap((d:Row)=>d.events??[]))} tr={uiLanguage==='tr'}/><EvidenceSummary findings={findingRows} language={uiLanguage}/></>}<section className="case-section"><h3>{t('Related findings')} {findingRows!==null&&<span>{findingRows.length}</span>}</h3>{findingRows===null?<p role="status" className="muted-note">{uiLanguage==='tr'?'Bağlı bulgular alınamadı.':'Linked findings are unavailable.'}</p>:findingRows.length?findingRows.map((finding:Row)=><article className="finding-card" id={'case-finding-'+finding.id} tabIndex={-1} key={finding.id}><div className="finding-title"><div><b>{finding.title}</b><small>{finding.rule_id||'Detection'} · {date(finding.created_at)}</small></div><span className={cls(finding.severity)}>{finding.severity}</span></div><p>{finding.summary||'No summary was provided.'}</p>{finding.evidence&&<details><summary>{t('Detection evidence')}</summary><pre>{JSON.stringify(finding.evidence,null,2)}</pre></details>}{finding.events?.length>0&&<div className="table-wrap"><table><thead><tr><th>{t('EVENT')}</th><th>{t('HOST')}</th><th>{t('SOURCE')}</th><th>{t('DESTINATION')}</th><th>{t('TIME')}</th></tr></thead><tbody>{finding.events.map((event:Row)=><tr key={event.id} id={'case-event-'+finding.id+'-'+event.id} tabIndex={-1}><td>{eventLabel(event.event_type)}</td><td>{event.host_id||'—'}</td><td>{event.src_ip||'—'}{event.src_port?`:${event.src_port}`:''}</td><td>{event.dst_ip||'—'}{event.dst_port?`:${event.dst_port}`:''}</td><td>{date(event.event_time)}</td></tr>)}</tbody></table></div>}</article>):<Empty text={t('No linked findings. This case may have been created manually.')}/>}</section><section className="case-section"><h3>{t('Analyst notes')}</h3>{canMutate&&<form className="case-note-form" onSubmit={addNote}><textarea value={note} onChange={e=>setNote(e.target.value)} maxLength={8000} placeholder={t('Record what you checked and why…')}/><button className="primary" disabled={saving||!note.trim()}>{t('Add note')}</button></form>}{!Array.isArray(data.comments)?<p role="status" className="muted-note">{uiLanguage==='tr'?'Analist notları alınamadı.':'Analyst notes are unavailable.'}</p>:data.comments.length?data.comments.map((comment:Row)=><article className="case-comment" key={comment.id}><p>{comment.body}</p><small>{date(comment.created_at)}</small></article>):<Empty text={t('No analyst notes yet.')}/>}</section><section className="case-section"><h3>{t('Status history')}</h3>{historyRows===null?<p role="status" className="muted-note">{uiLanguage==='tr'?'Durum geçmişi alınamadı.':'Status history is unavailable.'}</p>:historyRows.length?historyRows.map((entry:Row)=><div className="history-row" key={entry.id}><span>{entry.from_status||'created'} → {entry.to_status}</span><small>{date(entry.created_at)}</small></div>):<Empty text={t('No status changes recorded.')}/>}</section><section className="case-section response-simulation"><h3>{t('Response actions')} <span>{t('approval required')}</span></h3><p>{t('Simulations are audit records only. The three “Real…” actions are executed: after a different administrator approves one, the chosen sensor computer applies it to itself for a limited time (an IP block, a network isolation, or a disabled local account).')}</p>{canMutate&&<form className="case-note-form" onSubmit={proposeResponse}><label>{uiLanguage==='tr'?'Müdahale türü':'Response type'}<select value={responseType} onChange={e=>{setResponseType(e.target.value);setResponseSensor('');setResponseMinutes(EXECUTED_ACTIONS[e.target.value]?.def||60)}} disabled={saving}><optgroup label={uiLanguage==='tr'?'Simülasyon':'Simulation'}><option value="simulate_host_isolation">{t('Host isolation')}</option><option value="simulate_account_disable">{t('Account disable')}</option><option value="simulate_source_ip_block">{t('Source IP block')}</option></optgroup><optgroup label={uiLanguage==='tr'?'Gerçek müdahale':'Real action'}>{Object.entries(EXECUTED_ACTIONS).map(([value,action])=><option key={value} value={value}>{action.label}</option>)}</optgroup></select></label>{responseType!=='isolate_host'&&<label>{t('Target')}<input value={responseTarget} onChange={e=>setResponseTarget(e.target.value)} maxLength={512} placeholder={EXECUTED_ACTIONS[responseType]?.target||'Host, account, or source IP'} required disabled={saving}/></label>}{EXECUTED_ACTIONS[responseType]&&<><label>{responseType==='isolate_host'?'Sensor computer to isolate':'Sensor computer that applies it'}<select value={responseSensor} onChange={e=>setResponseSensor(e.target.value)} disabled={saving} required><option value="">{t('Choose a sensor…')}</option>{(data.response_recommendation?.enforcing_sensors||[]).filter((sensor:Row)=>(sensor.capabilities||[]).includes(EXECUTED_ACTIONS[responseType].capability)).map((sensor:Row)=><option key={sensor.sensor_id} value={sensor.sensor_id} disabled={!sensor.online}>{sensor.name}{sensor.online?'':' — '+t('offline')}</option>)}</select></label>{(()=>{const able=(data.response_recommendation?.enforcing_sensors||[]).filter((sensor:Row)=>(sensor.capabilities||[]).includes(EXECUTED_ACTIONS[responseType].capability));return able.length>0&&!able.some((sensor:Row)=>sensor.online)&&<small className="field-error" role="alert">{t('Every sensor that could carry this out is offline. Start the sensor first; nothing can be proposed until it reports.')}</small>})()}{!(data.response_recommendation?.enforcing_sensors||[]).some((sensor:Row)=>(sensor.capabilities||[]).includes(EXECUTED_ACTIONS[responseType].capability))&&<small>{t('No sensor currently allows this action. On the Sensors page, stop the sensor, tick the matching “Allow this computer…” box, and start it again.')}</small>}{responseType==='isolate_host'&&<small>{t('Isolation cuts the chosen computer off from the network and the internet for the whole duration, except for the SentinelAI server. Everyone using that computer loses their connections.')}</small>}<label>{t('Duration (minutes)')}<input type="number" min={EXECUTED_ACTIONS[responseType].min} max={EXECUTED_ACTIONS[responseType].max} value={responseMinutes} onChange={e=>setResponseMinutes(Number(e.target.value))} disabled={saving} required/></label></>}<label>{t('Reason')}<textarea value={responseRationale} onChange={e=>setResponseRationale(e.target.value)} minLength={10} maxLength={2000} placeholder={t('Why should an analyst consider this action?')} required disabled={saving}/></label>{!!EXECUTED_ACTIONS[responseType]&&!!responseSensor&&(data.response_recommendation?.enforcing_sensors||[]).some((sensor:Row)=>sensor.sensor_id===responseSensor&&!sensor.online)&&<OfflineLock language={uiLanguage}/>}<button className="primary" disabled={saving||(responseType!=='isolate_host'&&!responseTarget.trim())||responseRationale.trim().length<10||(!!EXECUTED_ACTIONS[responseType]&&!responseSensor)||(!!EXECUTED_ACTIONS[responseType]&&(data.response_recommendation?.enforcing_sensors||[]).some((sensor:Row)=>sensor.sensor_id===responseSensor&&!sensor.online))}>{EXECUTED_ACTIONS[responseType]?'Propose real action':'Propose simulation'}</button></form>}
 <div role="status">{saving?(uiLanguage==='tr'?'Kaydediliyor…':'Saving…'):null}</div>
 <button type="button" className="secondary" disabled={saving} onClick={()=>void load()}>{uiLanguage==='tr'?'Müdahale durumunu yenile':'Refresh response progress'}</button>
 {canMutate&&<details>
   <summary>{uiLanguage==='tr'?'YZ analizini aç':'Open AI analysis'}</summary>
   <p>{uiLanguage==='tr'?'Vaka modunda bu kimliği kullanın':'Use this ID in case mode'} <code>{caseRow.id}</code></p>
   <Assistant language={uiLanguage} apiRequest={api}/>
 </details>}
 {data.response_simulations?.length?data.response_simulations.map((item:Row)=><article className="case-comment response-record" key={item.id}><div><b>{EXECUTED_ACTIONS[item.action_type]?(uiLanguage==='tr'?'Gerçek müdahale':'Real action'):(uiLanguage==='tr'?'Simülasyon':'Simulation')} · {item.action_type.replace(/_/g,' ')}</b><span className="status processing">{item.status}</span></div><p><b>{t('Target:')}</b> {item.target}</p><p>{item.rationale}</p><small>{date(item.created_at)} · {EXECUTED_ACTIONS[item.action_type]?`approve before ${date(item.expires_at)} · lasts ${item.duration_minutes} minutes`:`expires ${date(item.expires_at)} · no real action performed`}</small>{EXECUTED_ACTIONS[item.action_type]&&<ResponseLifecycle action={item as any} language={uiLanguage}/>}{EXECUTED_ACTIONS[item.action_type]&&item.enforcement_status&&<p><b>{t('Enforcement:')}</b> <span className={'status '+(item.enforcement_status==='applied'?'completed':item.enforcement_status==='pending'||item.enforcement_status==='dispatched'||item.enforcement_status==='removal_pending'?'processing':'disabled')}>{({pending:'waiting for the sensor',dispatched:'sent to the sensor, waiting for its result',applied:'in effect',refused:'refused by the sensor',failed:'failed',removal_pending:'being lifted',removed:'lifted',cancelled:'cancelled'} as Record<string,string>)[item.enforcement_status]||item.enforcement_status}</span>{item.enforcement_status==='applied'&&item.block_until&&<> {t('until')} {date(item.block_until)}</>}{item.enforcement_detail&&<small> {item.enforcement_detail}</small>}</p>}{item.rejection_note&&<p><b>{t('Rejection note:')}</b> {item.rejection_note}</p>}<div className="response-actions">{isAdmin&&item.status==='proposed'&&item.requested_by!==actorId&&<><button className="secondary" disabled={saving} onClick={()=>void transitionResponse(item.id,'approve')}>{t('Approve')}</button><button className="secondary" disabled={saving} onClick={()=>void transitionResponse(item.id,'reject')}>{t('Reject')}</button></>}{isAdmin&&item.status==='proposed'&&item.requested_by===actorId&&<small>{t('Another administrator must approve your proposal.')}</small>}{isAdmin&&item.status==='approved'&&!EXECUTED_ACTIONS[item.action_type]&&<button className="secondary" disabled={saving} onClick={()=>void transitionResponse(item.id,'simulate')}>{t('Record simulation')}</button>}{isAdmin&&EXECUTED_ACTIONS[item.action_type]&&(item.enforcement_status==='pending'||item.enforcement_status==='dispatched'||item.enforcement_status==='applied'||(item.enforcement_status==='failed'&&item.failure_code==='timeout'))&&<button className="sensor-stop" disabled={saving} onClick={()=>void transitionResponse(item.id,'unblock')}>{t('Lift now')}</button>}{isAdmin&&<SimulationEnd kind={item.action_type} status={item.status} tr={uiLanguage==='tr'} busy={saving} transition={step=>void transitionResponse(item.id,step)}/>}{item.status==='simulated'&&<small>{t('Approval recorded; no external action ran.')}</small>}</div></article>):<Empty text={t('No response simulations proposed for this case.')}/>}</section><aside className="case-guidance"><b>{t('Recommended review')}</b><p>{t('Verify the linked event evidence and confirm the source is within your authorized lab scope. SentinelAI never blocks or isolates anything by itself; a real action needs a proposal, a second administrator, and a sensor that was started with that action allowed.')}</p></aside></div>}</Drawer>
}
function columns(s:Section){return({Detections:['FINDING','SEVERITY','KIND','RULE','CREATED'],Cases:['CASE','STATUS','SEVERITY','PRIORITY','ASSIGNEE','UPDATED'],Events:['SOURCE','WHAT HAPPENED','SEVERITY','CONNECTION STARTED BY','CONTACTED ADDRESS','TIME'],Hosts:['HOST','FIRST SEEN','LAST SEEN','RECENT DATA','EVENTS','TELEMETRY TYPES'],Sensors:['SENSOR','STATE','LAST SIGNAL','RECORDS','SESSION STARTED'],Rules:['RULE','STATE','VERSION','DESCRIPTION'],Audit:['ACTION','ACTOR','TARGET','TIME'],Settings:[],Overview:[],Ingestion:[],'Network discovery':[]}as Partial<Record<Section,string[]>>)[s]||[]}
function cells(s:Section,r:Row,canMutate:boolean,assignees:Row[],update:(patch:Row)=>void,hidden:string[]=[]){if(s==='Detections')return <><td><button type="button" data-finding-trigger aria-haspopup="dialog" style={{background:'none',border:0,padding:0,color:'inherit',font:'inherit',textAlign:'left',cursor:'pointer'}}><b>{r.title}</b></button><small>{r.summary||r.detector_kind}</small></td><td><span className={cls(r.severity)}>{r.severity}</span></td><td>{r.detector_kind}</td><td>{r.rule_id||'—'}</td><td>{date(r.created_at)}</td></>;if(s==='Cases')return <><td><button type="button" data-case-trigger aria-haspopup="dialog" style={{background:'none',border:0,padding:0,color:'inherit',font:'inherit',textAlign:'left',cursor:'pointer'}}><b>{r.title}</b></button><small>{r.correlation_reason||'Analyst case'}</small></td><td>{canMutate?<select className="inline-select" value={r.status} aria-label={t('Case status')} onClick={e=>e.stopPropagation()} onChange={e=>{e.stopPropagation();update({status:e.target.value})}}><option value="new">{t('new')}</option><option value="investigating">{t('investigating')}</option><option value="resolved">{t('resolved')}</option><option value="false-positive">{t('false-positive')}</option></select>:t(r.status)}</td><td><span className={cls(r.severity)}>{t(r.severity?.toUpperCase()||'')}</span></td><td>{canMutate?<select className="inline-select" value={r.priority} aria-label={t('Case priority')} onClick={e=>e.stopPropagation()} onChange={e=>{e.stopPropagation();update({priority:e.target.value})}}>{['p1','p2','p3','p4'].map(priority=><option key={priority}>{priority}</option>)}</select>:r.priority?.toUpperCase()}</td><td>{canMutate&&assignees.length?<select className="inline-select assignee-select" value={r.assigned_to||''} aria-label={t('Assignee')} onClick={e=>e.stopPropagation()} onChange={e=>{e.stopPropagation();update({assigned_to:e.target.value||null})}}><option value="">{t('Unassigned')}</option>{assignees.map(person=><option key={person.id} value={person.id}>{person.full_name||person.email}</option>)}</select>:r.assigned_to?assignees.find(person=>person.id===r.assigned_to)?.full_name||t('Assigned') :t('Unassigned')}</td><td>{date(r.updated_at)}</td></>;if(s==='Hosts')return <><td><b>{r.host_id}</b><small>{t('Telemetry-reported host label')}</small></td><td>{date(r.first_seen)}</td><td>{date(r.last_seen)}</td><td><span className={`status ${telemetryRecent(r.last_seen)?'completed':''}`}>{telemetryRecent(r.last_seen)?'Seen in last 2 min':'No recent data'}</span></td><td>{r.event_count}</td><td>{eventTypeSummary(r.event_types||{})}</td></>;if(s==='Events')return <>
  {!hidden.includes('SOURCE')&&<td><span className={'source-badge'}>{t(eventSourceLabel(r))}</span><small>{r.source_name||r.source_type||t('Telemetry source')}</small></td>}
  {!hidden.includes('WHAT HAPPENED')&&<td><button type="button" data-event-trigger aria-haspopup="dialog" style={{background:'none',border:0,padding:0,color:'inherit',font:'inherit',textAlign:'left',cursor:'pointer'}}><b>{t(eventLabel(r.event_type))}</b></button><small>{r.event_type==='net.conn'?`${r.attributes?.application||r.attributes?.service||t('Network activity')} · ${r.host_id||t('Unknown device')}`:r.event_type==='process.start'?`${t('Program')}: ${(typeof r.attributes?.process_name==='string'?r.attributes.process_name.split(/[\\/]/).pop():null)||t('Not available')} · ${r.host_id||t('Unknown device')}`:r.event_type?.startsWith('auth.')?`${t('Account')}: ${r.attributes?.username||t('Not available')} · ${r.host_id||t('Unknown device')}`:`${r.host_id||t('Unknown device')} · ${date(r.event_time)}`}</small></td>}
  {!hidden.includes('SEVERITY')&&<td><span className={cls(r.severity)}>{t(r.severity?.toUpperCase()||'')}</span></td>}
  {!hidden.includes('CONNECTION STARTED BY')&&<td><span className="address-value">{r.src_ip||'—'}</span></td>}
  {!hidden.includes('CONTACTED ADDRESS')&&<td><span className="address-value">{r.dst_ip||'—'}</span></td>}
  {!hidden.includes('TIME')&&<td>{date(r.event_time)}</td>}
</>;if(s==='Sensors')return <><td><b>{r.source_name}</b><small>{r.host_name||t('Sensor session (host name not reported)')}{r.sensor_id?` · ID ${r.sensor_id.slice(0,8)}`:''}{r.sensor_version?` · v${r.sensor_version}`:''}</small><small>{r.capabilities?.length?r.capabilities.map((cap:string)=>cap==='network.headers'?t('Network headers'):cap==='windows.logon_events'?t('Windows sign-in events'):cap==='windows.process_events'?t('Windows process starts'):cap==='windows.security_change_events'?t('Windows account and security changes'):cap).join(' · '):t('Legacy session; capabilities not reported')}</small>{r.diagnostics&&<small>{r.diagnostics.windows_collection_state==='error'?t('Windows event source error'):r.diagnostics.windows_collection_state==='enabled'?t('Windows event source checked'):r.capabilities?.some((cap:string)=>cap.startsWith('windows.'))?t('Windows event collection off'):t('Network header collection')} · {r.diagnostics.events_forwarded||0} {t('events forwarded')} · {r.diagnostics.last_event_forwarded_at?`${t('Last event')} ${date(r.diagnostics.last_event_forwarded_at)}`:t('No events forwarded yet')}{r.diagnostics.windows_event_ids_configured?.length?` · ${t('Windows event IDs selected')}: ${r.diagnostics.windows_event_ids_configured.join(', ')}`:''}{r.diagnostics.windows_event_ids_seen?.length?` · ${t('Windows event IDs observed')}: ${r.diagnostics.windows_event_ids_seen.join(', ')}`:''}</small>}</td><td><span className={`status ${r.state==='online'?'completed':r.state==='stale'?'processing':'disabled'}`}>{r.state==='online'?t('Online'):r.state==='stale'?t('Signal delayed'):t('Stopped')}</span></td><td>{date(r.last_heartbeat_at)}</td><td>{(r.stats?.accepted||0).toLocaleString(uiLanguage==='tr'?'tr-TR':'en-US')}</td><td>{date(r.started_at)}</td></>;if(s==='Rules')return <><td><b>{r.title}</b><small>{r.rule_id}</small></td><td><span className={`status ${r.enabled?'completed':'disabled'}`}>{r.enabled?'enabled':'disabled'}</span><button type="button" className="rule-toggle" data-preview aria-haspopup="dialog" aria-label={(uiLanguage==='tr'?'Önizle ':'Preview ')+r.title}>{uiLanguage==='tr'?'Önizle':'Preview'}</button></td><td>v{r.current_version}</td><td>{r.description}</td></>;return <><td><b>{r.action}</b></td><td>{r.actor_id||'System'}</td><td>{r.target_type}{r.target_id?` · ${r.target_id}`:''}</td><td>{date(r.created_at)}</td></>}
