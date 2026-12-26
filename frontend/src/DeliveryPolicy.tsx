import {useState} from 'react'
import {api} from './services/http'

type Policy={sensor_id:string,batch_size:number,flush_seconds:number}
export type ManagedSensor={sensor_id:string,status:string,delivery_policy?:Policy|null}
export default function DeliveryPolicy({sensor,tr,reload}:{sensor:ManagedSensor,tr:boolean,reload:()=>void}){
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
    <form key={JSON.stringify(policy)} onSubmit={e=>{e.preventDefault();void save(e.currentTarget)}} onChange={()=>setState('idle')}>
      <fieldset disabled={state==='saving'}>
        <label>{t('Events per batch','Paket başına olay')}<input required name="batch_size" type="number" min={1} max={100} defaultValue={policy?.batch_size}/></label>
        <label>{t('Flush interval (seconds)','Gönderim aralığı (saniye)')}<input required name="flush_seconds" type="number" min={1} max={60} defaultValue={policy?.flush_seconds}/></label>
        <button className="secondary">{t('Assign policy','Politika ata')}</button>
      </fieldset>
    </form>
    <small role="status">{state==='saving'?t('Saving…','Kaydediliyor…'):state==='saved'
      ?t('Assigned on server. Device application unverified.','Sunucuya kaydedildi. Cihazda uygulandığı doğrulanmadı.')
      :state==='failed'?t('Assignment unverified. Refresh and check.','Atama doğrulanamadı. Yenileyip kontrol edin.'):''}</small>
  </details>
}
