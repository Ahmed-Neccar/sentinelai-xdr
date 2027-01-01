import {localDate} from '../../format'
import { Lock } from 'lucide-react'
import Stepper from '../../components/ui/Stepper'
import { translate, type Language } from '../../i18n'
import { LIFECYCLE_STEPS, lifecycleOf, type ResponseAction } from '../../services/responses'

const END_TEXT: Record<string, string> = {
  rejected: 'Rejected before it was approved',
  expired: 'Expired before it was approved',
  refused: 'The sensor refused it',
  failed: 'It failed on the sensor',
  cancelled: 'Cancelled before it reached the sensor',
  lifted: 'Reported as lifted. Current state has not been independently verified.',
}

// A local deadline records missing confirmation, not what happened on a device.
export function deliveryIssue(code: string | null | undefined, language: Language) {
  const tr = language === 'tr'
  if (code === 'timeout') return {
    stage: tr ? 'Sonuç teyidi' : 'Confirmation',
    label: tr ? 'Sonuç doğrulanamadı' : 'Outcome unconfirmed',
    explanation: tr ? 'Sensör zamanında sonuç bildirmedi. İşlemin uygulanıp uygulanmadığı bilinmiyor.'
      : 'No sensor result arrived in time. It is unknown whether the action took effect.'
  }
  if (code === 'not_delivered') return {
    stage: tr ? 'Gönderim' : 'Dispatch',
    label: tr ? 'Teslim edilemedi' : 'Not delivered',
    explanation: tr ? 'İşlem zamanında sensöre iletilemedi.' : 'The action was not delivered to the sensor in time.'
  }
  return null
}

/** proposed, approved, dispatched, executed or failed: where a real response action stands. */
export default function ResponseLifecycle({ action, language }: { action: Pick<ResponseAction, 'status'> & Partial<ResponseAction>; language: Language }) {
  const t = (text: string) => translate(text, language)
  const { index, failedAt, ended } = lifecycleOf(action)
  const tr=language==='tr'
  const stageLabels = tr
    ? { proposed: 'Öneri', approved: 'Onay', dispatched: 'Gönderim', executed: 'Uygulama' }
    : { proposed: 'Proposal', approved: 'Approval', dispatched: 'Dispatch', executed: 'Execution' }
  const issue = ended === 'failed' ? deliveryIssue(action.failure_code, language) : null
  if (issue && action.failure_code === 'timeout') stageLabels.executed = issue.stage
  const failure = issue && action.failure_code === 'not_delivered' ? 2 : failedAt
  const steps = LIFECYCLE_STEPS.map(key => ({ key, label: stageLabels[key] }))
  return (
    <div className="lifecycle">
      {action.target && <p style={{overflowWrap:'anywhere'}}>
        <b>{tr?'Hedef':'Target'}</b> · {action.target}
        {action.sensor_id && <> · {tr?'Sensör':'Sensor'} · {action.sensor_id}</>}
        {action.duration_minutes!=null && <> · {action.duration_minutes} {tr?'dakika':'minutes'}</>}
        {action.block_until && <> · {tr?'Bitiş':'Ends'} · {localDate(action.block_until,language)}</>}
      </p>}
      {action.enforcement_status==='removal_pending' && <p role="status">{tr?'Kaldırma istendi. Sensör onayı bekleniyor.':'Removal requested. Waiting for sensor confirmation.'}</p>}
      <Stepper steps={steps} currentIndex={failure ?? index} failedAt={failure} label={t('Response action progress')} language={language} />
      {issue && <p role="status" className="lifecycle-end bad">{issue.explanation}</p>}
      {ended && !issue && <p className={failedAt !== undefined ? 'lifecycle-end bad' : 'lifecycle-end'}>{t(END_TEXT[ended] ?? ended)}{action.enforcement_detail ? ` — ${action.enforcement_detail}` : ''}</p>}
    </div>
  )
}

/** Shown in place of the propose button when the chosen sensor cannot take an action right now. */
export function OfflineLock({ language }: { language: Language }) {
  const t = (text: string) => translate(text, language)
  return <p className="offline-lock" role="alert"><Lock size={14} /> {t('The target sensor is offline. Actions are locked until it reports again.')}</p>
}

export function SimulationEnd({kind,status,tr,busy,transition}:{
  kind:string,status:string,tr:boolean,busy:boolean,transition:(step:'cancel'|'rollback')=>void
}){
  if(!['simulate_host_isolation','simulate_account_disable','simulate_source_ip_block'].includes(kind))return null
  if(status==='rolled_back'||status==='cancelled')return <small role="status">{status==='cancelled'
    ?(tr?'Simülasyon iptal edildi.':'Simulation cancelled.')
    :(tr?'Simülasyon geri alındı.':'Simulation rolled back.')}</small>
  if(!['proposed','approved','simulated'].includes(status))return null
  const rollback=status==='simulated'
  const label=rollback?(tr?'Simülasyonu geri al':'Roll back simulation'):(tr?'Simülasyonu iptal et':'Cancel simulation')
  return <button type="button" className="secondary" disabled={busy}
    onClick={()=>{if(window.confirm(label+'?'))transition(rollback?'rollback':'cancel')}}>{label}</button>
}
