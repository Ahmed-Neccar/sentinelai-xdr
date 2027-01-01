import {useEffect,useState} from 'react'
import {localDate} from './format'
import {report} from './AccountLab'

const phases = {
  unconfigured:['Not configured','Yapılandırılmadı'],inactive:['Inactive','Etkin değil'],
  trial:['Trial','Deneme'],paid:['Paid','Ücretli'],grace:['Grace period','Ek süre'],
  expired:['Expired','Süresi doldu'],revoked:['Revoked','İptal edildi'],
  clock_rollback:['Clock moved backwards','Sistem saati geri alındı']
}
type License = {phase:keyof typeof phases,plan:string|null,enforced:boolean,devices:number,
  seats:number|null,revision:number,read:boolean,write:boolean,expires_at:string|null}
type Props={roles:string[],tr:boolean,request:(path:string,init?:RequestInit)=>Promise<unknown>}
function valid(data:unknown):data is License{
  const value=data as License
  return !!value && typeof value.phase==='string' && Object.prototype.hasOwnProperty.call(phases,value.phase) &&
    [value.enforced,value.read,value.write].every(v=>typeof v==='boolean') &&
    [value.devices,value.revision].every(v=>Number.isSafeInteger(v)&&v>=0) &&
    (value.seats===null||Number.isSafeInteger(value.seats)) &&
    [value.plan,value.expires_at].every(v=>v===null||typeof v==='string')
}
function licenseForDisplay(data:unknown):License{
  if(!data||typeof data!=='object'||!('expires_at' in data))throw Error()
  const expiry=data.expires_at
  if(typeof expiry==='number'){
    // GET returns Unix seconds. toISOString rejects instants outside the Date range.
    if(!Number.isSafeInteger(expiry)||expiry<=0)throw Error()
    data={...data,expires_at:new Date(expiry*1000).toISOString()}
  }else if(typeof expiry==='string'){
    // Keep zoned ISO timestamps, but reject calendar dates that Date would roll forward.
    const iso=/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/
    const day=expiry.slice(0,10)
    if(!iso.test(expiry)||!Number.isFinite(Date.parse(expiry))||
       new Date(day).toISOString().slice(0,10)!==day)throw Error()
  }
  if(!valid(data))throw Error()
  return data
}
export default function LicensePanel(props:Props){
  return props.roles.includes('administrator')?<AdminLicense {...props}/>:null
}
function AdminLicense({tr,request}:Props){
  const [license,setLicense]=useState<License>()
  const [state,setState]=useState<'loading'|'ready'|'failed'|'saving'|'saved'>('loading')
  const t=(en:string,tu:string)=>tr?tu:en
  const busy=state==='loading'||state==='saving'
  useEffect(()=>{
    if(state!=='loading')return
    const controller=new AbortController()
    request('/commercial/license',{signal:controller.signal}).then(data=>{
      if(controller.signal.aborted)return
      setLicense(licenseForDisplay(data))
      setState('ready')
    }).catch(()=>{if(!controller.signal.aborted)setState('failed')})
    return ()=>controller.abort()
  },[request,state])
  async function apply(form:HTMLFormElement){
    if(busy||!license?.enforced||!window.confirm(t('Apply this signed license to the current organization?','İmzalı lisans bu kuruluşa uygulansın mı?')))return
    const values=new FormData(form)
    setState('saving')
    try{
      const data=await request('/commercial/license',{method:'POST',body:JSON.stringify({
        body:values.get('body'),signature:values.get('signature')
      })})
      const displayed=licenseForDisplay(data)
      form.reset()
      setLicense(displayed)
      setState('saved')
    }catch{
      setLicense(undefined)
      setState('failed')
    }
  }
  const yes=(v:boolean)=>v?t('Yes','Evet'):t('No','Hayır')
  const planLabel=license?.plan==='Starter'?'Demo/Free':license?.plan==='Professional'?'Pro':license?.plan??'—'
  const seatsLabel=license?.seats===null && license.enforced && license.plan==='Enterprise' &&
    ['trial','paid','grace','expired','clock_rollback'].includes(license.phase)?t('Unlimited','Sınırsız'):license?.seats??'—'
  const rows=license?[
    [t('License status','Lisans durumu'),phases[license.phase][tr?1:0]],
    [t('Enforced','Denetim etkin'),yes(license.enforced)],
    [t('Plan','Paket'),planLabel],
    [t('Active devices / seats','Etkin cihaz / kapasite'),license.devices+' / '+seatsLabel],
    [t('Read','Okuma'),yes(license.read)],[t('Ingestion','Veri alımı'),yes(license.write)],
    [t('Revision','Sürüm'),String(license.revision)],
    [t('Expires','Bitiş'),license.expires_at?localDate(license.expires_at,tr?'tr':'en'):'—']
  ]:[]
  return <section className="panel preferences" style={{overflowWrap:'anywhere'}}>
    <h2>{t('Organization license','Kuruluş lisansı')}</h2>
    <p role="status">{busy?t('Please wait…','Lütfen bekleyin…'):state==='failed'
      ?t('License status unavailable. Refresh to verify before retrying.','Lisans durumu alınamadı. Tekrar denemeden önce yenileyip doğrulayın.')
      :state==='saved'?t('License applied.','Lisans uygulandı.'):''}</p>
    <button className="secondary" disabled={busy} onClick={()=>{setLicense(undefined);setState('loading')}}>{t('Refresh license','Lisansı yenile')}</button>
    {license && <>
      <dl className="preference-grid">{rows.map(([key,value])=><div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}</dl>
      {['CSV','Excel','PDF'].map(format=><button key={format} className="secondary" onClick={()=>report(rows,format)}>{format==='PDF'?t('Print / Save PDF','Yazdır / PDF kaydet'):format}</button>)}
      {license.enforced && <details><summary>{t('Apply signed license','İmzalı lisans uygula')}</summary>
        <form onSubmit={e=>{e.preventDefault();void apply(e.currentTarget)}}>
          <label>{t('Signed JSON','İmzalı JSON')}<textarea required name="body" maxLength={4096} autoComplete="off" spellCheck={false}/></label>
          <label>{t('Signature (base64)','İmza (base64)')}<input required name="signature" maxLength={128} autoComplete="off"/></label>
          <button disabled={busy} type="submit">{t('Apply','Uygula')}</button>
        </form>
      </details>}
    </>}
  </section>
}
