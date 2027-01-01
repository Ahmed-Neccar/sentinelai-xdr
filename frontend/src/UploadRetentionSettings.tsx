import {useEffect,useState} from 'react'
import {Check} from 'lucide-react'
import {translate,type Language} from './i18n'

type Settings = {
  upload_retention_days:number
  effective_retention_days?:number|null
  effective_archive_days?:number|null
  effective_upload_retention_days?:number|null
  retention_cleanup_enabled?:boolean
}

export default function UploadRetentionSettings({language,request,setError}:{
  language:Language
  request:(path:string,init?:RequestInit)=>Promise<unknown>
  setError:(message:string)=>void
}) {
  const t=(text:string)=>translate(text,language)
  const [days,setDays]=useState(30),[busy,setBusy]=useState(false),[saved,setSaved]=useState(false)
  const [settings,setSettings]=useState<Settings|null>(null)
  const [loaded,setLoaded]=useState(false)
  const receive=(value:unknown)=>{
    const data=value as Settings
    if(!data||!Number.isInteger(data.upload_retention_days)||data.upload_retention_days<1||data.upload_retention_days>3650)throw Error('Invalid retention setting')
    setDays(data.upload_retention_days);setSettings(data);setLoaded(true)
  }
  useEffect(()=>{
    let live=true
    request('/settings').then(value=>{if(live)receive(value)}).catch(error=>{if(live)setError(error instanceof Error?error.message:'Unable to load upload retention setting')})
    return ()=>{live=false}
  },[request,setError])
  async function save(){
    setBusy(true);setSaved(false)
    try{
      receive(await request('/settings',{method:'PATCH',body:JSON.stringify({upload_retention_days:days})}))
      setSaved(true)
    }catch(error){
      setSettings(null)
      setError(error instanceof Error?error.message:'Unable to save upload retention setting')
    }finally{setBusy(false)}
  }
  const duration=(value:unknown,minimum:number)=>typeof value==='number'&&Number.isInteger(value)&&value>=minimum&&value<=3650?String(value):t('Effective retention unknown')
  return <div className="content"><section className="panel preferences">
    <div className="panel-head"><div><h2>{t('Imported source-file retention')}</h2><p>{t('The configured period is a request. Source-file cleanup uses effective retention and may be paused. Other records follow separate retention rules.')}</p></div></div>
    <div className="preference-grid">
      <label>{t('Configured source-file retention (days)')}<input type="number" min={1} max={3650} value={days} onChange={event=>{setDays(Number(event.target.value));setSaved(false)}}/></label>
      <button className="primary" disabled={busy||days<1||days>3650||!Number.isInteger(days)||!loaded} onClick={()=>void save()}>{t(busy?'Saving…':'Save retention period')}</button>
      {saved&&<p className="preferences-note"><Check size={15}/>{t('Retention period saved. Effective settings are shown below.')}</p>}
    </div>
    <small>{t('Default: 30 days. Allowed range: 1-3650 days.')}</small>
    <dl aria-live="polite">
      <dt>{t('Effective source-file retention (days)')}</dt><dd>{duration(settings?.effective_upload_retention_days,1)}</dd>
      <dt>{t('Effective hot-event retention (days)')}</dt><dd>{duration(settings?.effective_retention_days,1)}</dd>
      <dt>{t('Effective archive retention (days)')}</dt><dd>{duration(settings?.effective_archive_days,0)}</dd>
      <dt>{t('Cleanup policy status')}</dt><dd>{t(settings?.retention_cleanup_enabled===false?'Cleanup paused':settings?.retention_cleanup_enabled===true?'Cleanup allowed by policy':'Cleanup status unknown')}</dd>
    </dl>
    <small>{t('Effective policy does not confirm that cleanup has run.')}</small>
  </section></div>
}
