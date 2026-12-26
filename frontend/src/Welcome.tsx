import {useRef,useLayoutEffect,useState} from 'react'
import {localDate} from './format'

export {localDate} from './format'

export function Welcome({storage,tr,count,openCases}:{storage:string,tr:boolean,count?:number,openCases?:()=>void}){
  const key=storage+'.welcome.v1'
  const [initial]=useState(()=>{
    try { return {available:true,step:localStorage.getItem(key)?-1:0} }
    catch { return {available:false,step:0} }
  })
  const [step,go]=useState(initial.step)
  const focusTarget=useRef<HTMLElement|null>(null)
  const moved=useRef(false)
  useLayoutEffect(()=>{
    if(moved.current) focusTarget.current?.focus()
    moved.current=true
  },[step])
  const t=(en:string,turkish:string)=>tr?turkish:en
  const title=t('Getting started','Başlarken')
  if(step<0)return <button ref={node=>{focusTarget.current=node}} onClick={()=>go(0)}>{title}</button>
  const checks=[
    ['Local storage','Yerel depolama',initial.available],
    ['Time zone','Saat dilimi',Boolean(Intl.DateTimeFormat().resolvedOptions().timeZone)],
    ['Dashboard data','Pano verileri',count!==undefined]
  ] as const
  function close(){
    try { localStorage.setItem(key,'done') } catch { /* Dismiss for this session only. */ }
    go(-1)
  }
  return <section aria-label={title} className="first-run">
    <div aria-live="polite" aria-atomic="true">
      <h2 tabIndex={-1} ref={node=>{focusTarget.current=node}}>{title} · {step+1}/4</h2>
      {step===0 && <><h3>{t('Browser and service requirements','Tarayıcı ve hizmet gereksinimleri')}</h3>
        <ul>{checks.map(([en,tu,ok])=><li key={en}>{t(en,tu)} — {ok?t('Ready','Hazır'):t('Unavailable','Kullanılamıyor')}</li>)}</ul></>}
      {step===1 && <><h3>{t('First data','İlk veri')}</h3>
        <p>{count===undefined?t('Event count unavailable','Olay sayısı alınamadı'):count?
          t('Stored events','Kayıtlı olaylar')+' · '+count.toLocaleString(tr?'tr-TR':'en-US'):
          t('No events yet. Use synthetic data in Ingestion or continue with the offline sample.','Henüz olay yok. Veri alımında sentetik veri kullanın veya çevrimdışı örnekle devam edin.')}</p></>}
      {step===2 && <p>{t('Sample case 01 · Review three failed sign-ins on DEMO-PC at ','Örnek vaka 01 · DEMO-PC üzerindeki üç başarısız oturumu inceleyin. Saat ')}{localDate('2026-01-01T10:00:00Z',tr?'tr':'en')}</p>}
      {step===3 && <p>{t('Sample timeline · All three attempts came from the training simulator. Record the evidence and classify as a drill. No case was saved.','Örnek zaman çizelgesi · Üç deneme de eğitim simülatöründen geldi. Kanıtı not edin ve tatbikat olarak sınıflandırın. Vaka kaydedilmedi.')}</p>}
    </div>
    <button disabled={!step} onClick={()=>go(step-1)}>{t('Back','Geri')}</button>
    <button onClick={()=>step===3?close():go(step+1)}>{step===3?t('Finish','Bitir'):t('Next','İleri')}</button>
    {step===3 && openCases && <button onClick={()=>{close();openCases()}}>{t('Open the case queue','Vaka kuyruğunu aç')}</button>}
    {step<3 && <button onClick={close}>{t('Skip','Atla')}</button>}
  </section>
}
