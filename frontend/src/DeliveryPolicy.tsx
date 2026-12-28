import {useState} from 'react'
import {api} from './services/http'

type Policy={sensor_id:string,batch_size:number,flush_seconds:number}
export type ManagedSensor={sensor_id:string,status:string,policy_revision?:string|number,policy_applied_at?:string|null,identity_verified?:boolean,delivery_policy?:Policy|null}
export default function DeliveryPolicy({sensor,tr,reload,now=Date.now()}:{sensor:ManagedSensor,tr:boolean,reload:()=>void,now?:number}){
  const [state,setState]=useState<'idle'|'saving'|'saved'|'failed'>('idle')
  const policy=sensor.delivery_policy?.sensor_id===sensor.sensor_id?sensor.delivery_policy:null
  const t=(en:string,tu:string)=>tr?tu:en
  if(sensor.status!=='active')return null
  async function save(form:HTMLFormElement){
    const fields=new FormData(form)
    const batch_size=Number(fields.get('batch_size'))
    const flush_seconds=Number(fields.get('flush_seconds'))
    if(state==='saving'||!form.checkValidity())return
    if(!window.confirm(t('Assign delivery settings to this sensor?','Teslim ayarları bu sensöre atansın mı?')+' '+sensor.sensor_id+' · '+batch_size+' / '+flush_seconds+' s'))return
    setState('saving')
    try{
      const saved=await api<Policy>('/ingest/live/sensors/'+encodeURIComponent(sensor.sensor_id)+'/policy',{
        method:'PUT',body:JSON.stringify({batch_size,flush_seconds})
      })
      if(saved.sensor_id!==sensor.sensor_id||saved.batch_size!==batch_size||saved.flush_seconds!==flush_seconds)throw Error()
      setState('saved')
      reload()
    }catch{setState('failed')}
  }
  return <details>
    <summary>{t('Delivery policy','Teslim politikası')} · {policy?policy.batch_size+' / '+policy.flush_seconds+' s':'—'}</summary>
    {sensor.policy_revision && <p>{t('Revision','Revizyon')} {sensor.policy_revision} · {
      policy && sensor.identity_verified!==false && sensor.policy_applied_at &&
      Number.isFinite(Date.parse(sensor.policy_applied_at)) && Date.parse(sensor.policy_applied_at)<=now
        ? t('Device confirmed','Cihaz teyit etti')+' · '+new Date(sensor.policy_applied_at).toLocaleString(tr?'tr-TR':'en-US',{timeZoneName:'short'})
        : t('Awaiting device','Cihaz teyidi bekleniyor')}</p>}
    <form key={JSON.stringify(policy)} onSubmit={e=>{e.preventDefault();void save(e.currentTarget)}} onChange={()=>setState('idle')}>
      <fieldset disabled={state==='saving'}>
        <label>{t('Events per batch','Paket başına olay')}<input required name="batch_size" type="number" min={1} max={100} defaultValue={policy?.batch_size}/></label>
        <label>{t('Flush interval (seconds)','Gönderim aralığı (saniye)')}<input required name="flush_seconds" type="number" min={1} max={60} defaultValue={policy?.flush_seconds}/></label>
        <button className="secondary">{t('Assign policy','Politika ata')}</button>
      </fieldset>
    </form>
    <small role="status">{state==='saving'?t('Saving…','Kaydediliyor…'):state==='saved'&&!sensor.policy_revision
      ?t('Assigned on server. Device application unverified.','Sunucuya kaydedildi. Cihazda uygulandığı doğrulanmadı.')
      :state==='failed'?t('Assignment unverified. Refresh and check.','Atama doğrulanamadı. Yenileyip kontrol edin.'):''}</small>
  </details>
}

export function BulkPolicy({sensors,tr,reload}:{sensors:ManagedSensor[],tr:boolean,reload:()=>void}){
  const active=sensors.filter(s=>s.status==='active')
  const [busy,setBusy]=useState(false)
  const [notice,setNotice]=useState('')
  if(!active.length)return null
  async function assign(form:HTMLFormElement){
    const data=new FormData(form)
    const sensor_ids=data.getAll('sensor').map(String)
    const batch_size=Number(data.get('batch'))
    const flush_seconds=Number(data.get('interval'))
    if(!sensor_ids.length||sensor_ids.length>100){
      setNotice(tr?'1–100 cihaz seçin':'Select 1–100 devices')
      return
    }
    if(busy||!form.checkValidity()||!window.confirm([tr?'Toplu politika ata?':'Assign bulk policy?',batch_size+' / '+flush_seconds+' s',...sensor_ids].join('\n')))return
    setBusy(true)
    setNotice('')
    try{
      const result=await api<{revision:string|number,sensor_ids:string[]}>('/ingest/live/policies/bulk',{
        method:'PUT',body:JSON.stringify({sensor_ids,batch_size,flush_seconds})
      })
      if(!result.revision||!Array.isArray(result.sensor_ids)||result.sensor_ids.length!==sensor_ids.length||
        !sensor_ids.every(id=>result.sensor_ids.includes(id)))throw Error()
      setNotice((tr?'Sunucuya kaydedildi. Revizyon ':'Saved on server. Revision ')+result.revision)
      reload()
    }catch{setNotice(tr?'Atama doğrulanamadı. Listeyi yenileyin.':'Assignment unverified. Refresh the list.')}
    finally{setBusy(false)}
  }
  return <details><summary>{tr?'Toplu politika':'Bulk policy'}</summary>
    <form onChange={()=>setNotice('')} onSubmit={e=>{e.preventDefault();void assign(e.currentTarget)}}>
      <fieldset disabled={busy}><legend>{tr?'Etkin cihazlar (1–100)':'Active devices (1–100)'}</legend>
        {active.map(s=><label key={s.sensor_id}><input type="checkbox" name="sensor" value={s.sensor_id}/>{s.sensor_id}</label>)}
        <label>{tr?'Paket boyutu':'Batch size'}<input type="number" required name="batch" min={1} max={100}/></label>
        <label>{tr?'Aralık (sn)':'Interval (s)'}<input type="number" required name="interval" min={1} max={60}/></label>
        <button>{tr?'Seçilenlere ata':'Assign to selected'}</button>
      </fieldset>
      <p role="status">{notice}</p>
    </form>
  </details>
}
