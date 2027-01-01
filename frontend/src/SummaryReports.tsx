import {useState} from 'react'
import {api} from './services/http'
import { consistentSummary, count } from './services/summary'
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
      if(!consistentSummary(summary))throw Error()
      const labels=[['event_count',t('Events','Olaylar')],['detection_count',t('Detections','Tespitler')],['open_cases',t('Open cases','Açık vakalar')]]
      const rows=labels.map(([key,label])=>{
        const value=count(summary[key])
        if(value===undefined)throw Error()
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
