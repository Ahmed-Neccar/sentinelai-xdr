import {useState} from 'react'
import {api} from './services/http'
import {report} from './AccountLab'

export default function SummaryReports({tr,roles}:{tr:boolean,roles:string[]}){
  const [busy,setBusy]=useState(false)
  const [failed,setFailed]=useState(false)
  const t=(en:string,tu:string)=>tr?tu:en
  if(!roles.some(role=>['administrator','analyst','auditor'].includes(role)))return null
  async function run(format:string){
    if(busy)return
    setBusy(true)
    setFailed(false)
    try{
      const summary=await api<Record<string,unknown>>('/reports/summary')
      const distribution=summary.severity_distribution
      if(distribution!==undefined){
        if(!distribution||typeof distribution!=='object'||Array.isArray(distribution))throw Error()
        let total=0
        for(const count of Object.values(distribution)){
          if(typeof count!=='number'||!Number.isSafeInteger(count)||count<0)throw Error()
          total+=count
        }
        if(total!==summary.detection_count)throw Error()
      }
      const labels=[['event_count',t('Events','Olaylar')],['detection_count',t('Detections','Tespitler')],['open_cases',t('Open cases','Açık vakalar')]]
      const rows=labels.map(([key,label])=>{
        const value=summary[key]
        if(typeof value!=='number'||!Number.isSafeInteger(value)||value<0)throw Error()
        return [label,String(value)]
      })
      report([[t('Metric','Ölçüm'),t('Value','Değer')],...rows,
        [t('Limitations','Sınırlamalar'),t('Synthetic records may be included. Rule hits do not confirm attacks. ML scores are experimental.',
          'Sentetik kayıtlar bulunabilir. Kural eşleşmeleri saldırıyı doğrulamaz. Makine öğrenmesi puanları deneyseldir.')]],format)
    }catch{setFailed(true)}
    finally{setBusy(false)}
  }
  return <div role="group" aria-label={t('Export summary','Özeti dışa aktar')} style={{display:'flex',gap:6,flexWrap:'wrap'}}>
    {['Excel','PDF','CSV'].map(format=><button key={format} disabled={busy} className="secondary" onClick={()=>void run(format)}>{format==='PDF'?t('Print / Save PDF','Yazdır / PDF kaydet'):format}</button>)}
    {failed&&<span role="alert">{t('Summary unavailable. Retry.','Özet alınamadı. Tekrar deneyin.')}</span>}
  </div>
}
