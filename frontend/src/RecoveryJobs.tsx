import {useRef,useState} from 'react'
import {api} from './services/http'

type Job={id:string,operation:'backup'|'restore',backup_id?:string,requester:string,approver?:string,status:'requested'|'approved'}
const uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i
export function RecoveryJobs({actor,tr}:{actor:string,tr:boolean}){
  const [job,setJob]=useState<Job>()
  const [backup,setBackup]=useState('')
  const [id,setId]=useState('')
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState(false)
  const pending=useRef<{key:string,id:string}|null>(null)
  const t=(en:string,tu:string)=>tr?tu:en
  async function run(action:'backup'|'restore'|'read'|'approve'){
    if(busy)return
    const create=action==='backup'||action==='restore'
    const target=action==='approve'?job?.id:id
    if(!create&&(!target||!uuid.test(target)))return
    if(action==='restore'&&!uuid.test(backup))return
    if(action==='approve'&&(!job||actor===job.requester||job.status!=='requested'))return
    if(action!=='read'&&!window.confirm(t('Record this request or approval? No execution.','Talep veya onay kaydedilsin mi? İşlem çalıştırılmaz.')+' '+(create?action+' '+(action==='restore'?backup:''):target)))return
    setBusy(true)
    setError(false)
    try{
      const key=action+(action==='restore'?backup:'')
      if(create&&pending.current?.key!==key)pending.current={key,id:crypto.randomUUID()}
      const result=await api<Job>('/recovery-jobs'+(create?'':'/'+target+(action==='approve'?'/approve':'')),
        create?{method:'POST',body:JSON.stringify({operation:action,request_id:pending.current?.id,...(action==='restore'?{backup_id:backup}:{})})}
        :action==='approve'?{method:'POST'}:undefined)
      if(!uuid.test(result.id)||!result.requester||!['backup','restore'].includes(result.operation)||
        !['requested','approved'].includes(result.status)||(create?(result.operation!==action||result.requester!==actor):result.id!==target)||
        (action==='restore'&&result.backup_id!==backup)||(action==='approve'&&(result.status!=='approved'||result.approver!==actor||result.operation!==job?.operation||result.requester!==job?.requester||result.backup_id!==job?.backup_id)))throw Error()
      if(create)pending.current=null
      setId(result.id)
      setJob(result)
    }catch{setError(true);setJob(undefined)}
    finally{setBusy(false)}
  }
  const label=(op:string)=>op==='backup'?t('Backup','Yedekleme'):t('Restore','Geri yükleme')
  return <details className="panel"><summary>{t('Recovery requests','Kurtarma talepleri')}</summary>
    <p>{t('Records only. A different administrator must approve. Nothing runs automatically.','Yalnızca kayıt oluşturur. Başka bir yönetici onaylamalıdır. Otomatik işlem yapılmaz.')}</p>
    <fieldset disabled={busy}>
      <button onClick={()=>void run('backup')}>{t('Request backup','Yedekleme talep et')}</button>
      <label>{t('Backup ID','Yedek kimliği')}<input value={backup} onChange={e=>setBackup(e.target.value.trim().toLowerCase())}/></label>
      <button disabled={!uuid.test(backup)} onClick={()=>void run('restore')}>{t('Request restore','Geri yükleme talep et')}</button>
      <label>{t('Request ID','Talep kimliği')}<input value={id} onChange={e=>{setId(e.target.value.trim().toLowerCase());setJob(undefined)}}/></label>
      <button disabled={!uuid.test(id)} onClick={()=>void run('read')}>{t('Check request','Talebi kontrol et')}</button>
      <p role="status" style={{overflowWrap:'anywhere'}}>{job&&[label(job.operation),job.id,job.backup_id,job.requester,job.approver,job.status==='approved'?t('Approved','Onaylandı'):t('Requested','Talep edildi')].filter(Boolean).join(' · ')}</p>
      {job?.status==='requested'&&actor!==job.requester&&<button onClick={()=>void run('approve')}>{t('Approve request','Talebi onayla')}</button>}
      {error&&<p role="alert">{t('Request unverified. Check or retry.','Talep doğrulanamadı. Kontrol edin veya yeniden deneyin.')}</p>}
    </fieldset>
  </details>
}
