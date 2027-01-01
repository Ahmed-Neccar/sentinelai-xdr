import { useEffect, useRef, useState } from 'react'
import { api } from '../services/http'

import { actions, previewTotals, isAcknowledged, isCenter, isPreview, type Step, type Center, type Version } from './automationContract'
import './automation.css'
const reasons = {trigger:'Tetikleyici farklı', scope:'Kapsam dışı', minimum:'Puan eşik altında'}
type Notice = {
  kind: 'loading' | 'saving' | 'previewing' | 'previewReady' | 'previewFailed' | 'previewInvalid' |
    'savedRefreshing' | 'savedStale' | 'saved' | 'current' | 'postFailed' |
    'unconfirmedStale' | 'loadFailed' | 'readStale' | 'position',
  detail?: string
  invalid?: 'history'|'preview'|'ack'
}

export default function AutomationCenter({language='tr', apiRequest=api}: {
  language?: 'tr'|'en'
  apiRequest?: (path:string, init?:RequestInit)=>Promise<unknown>
} = {}) {
  const t = (tr:string,en:string)=>language==='tr'?tr:en
  const labels = language==='tr'?reasons:{trigger:'Trigger mismatch',scope:'Outside scope',minimum:'Below threshold'}
  const [preview,setPreview] = useState<Version['runs']>()
  const drag = useRef<number|null>(null)
  const [ids,setIds] = useState([0])
  const next = useRef(1)
  function move(from:number,to:number) {
    if (writeDisabled || inFlight.current || from===to || to<0 || to>=steps.length) return
    function reorder<T,>(list:T[]) {
      const copy = [...list]
      copy.splice(to,0,...copy.splice(from,1))
      return copy
    }
    setPreview(undefined)
    setSteps(reorder(steps))
    setIds(reorder(ids))
    setNotice({kind:'position',detail:String(to+1)})
  }
  function evidence(run:Version['runs'][string], open=false) {
    const statuses: Record<string,string> = {
      skipped:t('Atlandı','Skipped'), simulated:t('Simüle edildi','Simulated'),
      timeout:t('Zaman aşımı','Timeout'), failed:t('Hata','Failed'),
      rolled_back:t('Geri alındı','Rolled back')
    }
    return <details open={open}>
      <summary>{statuses[run.status] ?? run.status} · {run.duration_seconds} {t('sn','s')}</summary>
      {run.reasons.map(reason=><p key={reason}>{labels[reason]}</p>)}
      <ol className="soar-track">{run.timeline.map((step,i)=><li key={i} style={{animationDelay:i*450+'ms'}}>
        {step.offset_seconds}–{step.offset_seconds+step.seconds} {t('sn','s')} · {step.product && step.product+' · '}{step.action}
      </li>)}</ol>
      {run.failure && <p>{run.failure.product} · {run.failure.action} · {statuses[run.failure.status]}</p>}
      {run.undo && <p>{t('Geri alma sırası','Undo order')} · {run.undo.join(' → ')}</p>}
      {run.artifacts?.map(a=><p key={a.id}>{a.kind} · {a.id} · {a.state} {a.body}</p>)}
    </details>
  }
  const [data, setData] = useState<Center>()
  const [steps, setSteps] = useState<Step[]>([{action: actions[0], seconds: 30}])
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<Notice>({kind:'loading'})
  // The ref closes the gap before React commits disabled controls (including form submits).
  const inFlight = useRef(false)
  // A successful write and an unconfirmed write both require a fresh read before any new POST.
  // Only an acknowledged write may show "Saved", even if the subsequent read fails.
  const syncReason = useRef<'saved'|'unconfirmed'|'read'|null>(null)
  const writeDisabled = busy || ['savedStale','postFailed','unconfirmedStale','loadFailed','readStale','previewInvalid'].includes(notice.kind)
  const messages: Record<Notice['kind'],string> = {
    loading:t('Yükleniyor…','Loading…'),
    saving:t('Kaydediliyor…','Saving…'),
    previewing:t('Önizleme hazırlanıyor…','Preparing preview…'),
    previewReady:preview ? t('Önizleme hazır','Preview ready')
      : t('Taslak değişti. Önizlemeyi yenileyin.','Draft changed. Preview again.'),
    previewFailed:t('Önizleme başarısız','Preview failed'),
    previewInvalid:t('Önizleme başarısız. İşlem yapmadan önce geçmişi yenileyin.','Preview failed. Refresh the history before taking action.'),
    savedRefreshing:t('Kaydedildi. Sürüm geçmişi yenileniyor…','Saved. Refreshing version history…'),
    savedStale:t('Kaydedildi. Sürüm geçmişi güncel değil. Geçmişi yenileyin; işlemi tekrarlamayın.',
      'Saved. Version history is out of date. Refresh the history; do not repeat the operation.'),
    saved:t('Kaydedildi','Saved'),
    current:t('Güncel','Up to date'),
    postFailed:t('Kayıt doğrulanamadı. Tekrar denemeden önce geçmişi yenileyin.',
      'Save not confirmed. Refresh the history before trying again.'),
    unconfirmedStale:t('Kayıt doğrulanamadı. Geçmiş yenilenemedi; işlemi tekrarlamadan geçmişi yeniden yenileyin.',
      'Save not confirmed. History refresh failed; refresh again before repeating the operation.'),
    loadFailed:t('Sürüm geçmişi yüklenemedi. Yenileyerek tekrar deneyin.',
      'Version history could not be loaded. Refresh to try again.'),
    readStale:t('Sürüm geçmişi güncel değil. İşlem yapmadan önce geçmişi yenileyin.',
      'Version history is out of date. Refresh the history before taking action.'),
    position:t('Yeni konum','New position')
  }
  async function refresh(path = '', payload?: object) {
    if (inFlight.current || (payload && syncReason.current)) return
    inFlight.current = true
    setBusy(true)
    try {
      if (payload) {
        setNotice({kind:path==='/preview'?'previewing':'saving'})
        if(path==='/preview')setPreview(undefined)
        try {
          const result = await apiRequest('/automation' + path, {method:'POST', body: JSON.stringify(payload)})
          if (path==='/preview') {
            if (!isPreview(result, payload, data)) {
              syncReason.current = 'read'
              setNotice({kind:'previewInvalid',invalid:'preview'})
              return
            }
            setPreview(result)
            setNotice({kind:'previewReady'})
            return
          }
          if(!isAcknowledged(path,payload,result)) {
            syncReason.current = 'unconfirmed'
            setPreview(undefined)
            setNotice({kind:'postFailed',invalid:'ack'})
            return
          }
          syncReason.current = 'saved'
          setPreview(undefined)
        } catch (error) {
          const detail = error instanceof Error ? error.message : undefined
          if (path==='/preview') {
            setNotice({kind:'previewFailed',detail})
          } else {
            // A rejected response may be a conflict or a lost acknowledgement. Do not suggest
            // repeating a possibly committed operation until the history has been reconciled.
            syncReason.current = 'unconfirmed'
            setNotice({kind:'postFailed',detail})
          }
          return
        }
      }
      setNotice({kind:syncReason.current==='saved'?'savedRefreshing':'loading'})
      let invalidHistory = false
      try {
        const result = await apiRequest('/automation')
        if (!isCenter(result)) {
          invalidHistory = true
          throw new Error('Invalid history shape')
        }
        setData(result)
        setPreview(undefined)
        setNotice({kind:syncReason.current==='saved'?'saved':'current'})
        syncReason.current = null
      } catch {
        setPreview(undefined)
        const invalid = invalidHistory?'history':undefined
        if (syncReason.current==='saved') {
          setNotice({kind:'savedStale',invalid})
        } else if (syncReason.current==='unconfirmed') {
          setNotice({kind:'unconfirmedStale',invalid})
        } else {
          syncReason.current = 'read'
          setNotice({kind:data?'readStale':'loadFailed',invalid})
        }
      }
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }
  useEffect(() => { void refresh() }, [])
  const counts = preview && previewTotals(preview)
  const latest = (book: string) => data?.versions.filter(v => v.book === book).slice(-1)[0]
  return <section className="soar" style={{overflowWrap:'anywhere',maxWidth:'48rem'}}>
    <h2>{t('Otomasyon merkezi','Automation center')}</h2>
    <p>{t('Yalnızca sentetik simülasyon. Cihazlara komut gönderilmez. Sürüm geçmişi kuruluşunuza özel olarak saklanır.','Synthetic simulation only. No device commands. Version history is stored for your organization.')}</p>
    <button disabled={busy} onClick={() => refresh()}>{t('Yenile','Refresh')}</button> <output role="status" aria-live="polite" aria-atomic="true"><span>{messages[notice.kind]}</span>{notice.detail && <> {notice.kind==='position'?'':'· '}<span>{notice.detail}</span></>}</output>
    {notice.invalid && <p role="alert">{notice.invalid==='history'
      ?t('Geçersiz sürüm geçmişi yanıtı.','Invalid version history response.')
      :notice.invalid==='preview'?t('Geçersiz önizleme yanıtı.','Invalid preview response.')
        :t('Geçersiz işlem onayı.','Invalid operation acknowledgement.')}</p>}
    {data?.write && <form onChange={()=>setPreview(undefined)} onSubmit={e => {
      e.preventDefault()
      const fields = new FormData(e.currentTarget)
      const book = String(fields.get('book'))
      const previewing = (e.nativeEvent as SubmitEvent).submitter?.id==='soar-preview'
      void refresh(previewing?'/preview':'', {book, source:fields.get("source") || undefined, base:latest(book)?.version ?? 0, steps,
        trigger:fields.get('trigger'), scope:fields.get('scope'),
        minimum:Number(fields.get('minimum')), ttl_minutes:Number(fields.get('ttl'))})
    }}>
      <fieldset disabled={writeDisabled} style={{minWidth:0,display:'grid',gap:10}}>
        <legend>{t('Yerel vaka ve taslak dışındaki adımlar bağımsız yönetici onayı gerektirir','Steps beyond local cases and drafts require independent administrator approval')}</legend>
        <label>{t('Öneri kaynağı','Suggestion source')} <select name="source">
          <option value="">Manual</option><option value="ai">AI</option><option value="ml">ML</option>
        </select></label>
        <label>{t('Plan','Playbook')} <select name="book"><option>triage</option><option>containment</option></select></label>
        <label>{t('Tetikleyici','Trigger')} <select name="trigger"><option>alert</option><option>case</option></select></label>
        <label>{t('Kapsam','Scope')} <select name="scope"><option>lab-a</option><option>lab-b</option></select></label>
        <label>{t('En düşük puan','Minimum score')} <input required name="minimum" type="number" min={0} max={100} defaultValue={70}/></label>
        <label>{t('Geçerlilik (dk)','Validity (min)')} <input required name="ttl" type="number" min={1} max={60} defaultValue={15}/></label>
        <small>Alt + ↑ / ↓ · {t("Adımı taşı","Move step")}</small>
        {steps.map((step,i) => <div className="soar-node" key={ids[i]}
          onKeyDown={e=>{
            if (e.altKey && ['ArrowUp','ArrowDown'].includes(e.key)) {
              e.preventDefault()
              move(i,i+(e.key==='ArrowUp'?-1:1))
            }
          }}
          onDragOver={e=>e.preventDefault()} onDrop={e=>{
            e.preventDefault()
            if (drag.current!==null) move(drag.current,i)
            drag.current=null
          }}>
          <span draggable={!writeDisabled} onDragStart={e=>{
            drag.current=i
            e.dataTransfer.setData('text/plain',String(i))
          }} onDragEnd={()=>{drag.current=null}}>⠿ {t('Sürükle','Drag')}</span>
          {[-1,1].map(d=><button key={d} type="button"
            aria-disabled={!steps[i+d]} aria-label={(d<0?t('Yukarı','Up'):t('Aşağı','Down'))+' '+(i+1)}
            onClick={()=>move(i,i+d)}>{d<0?'↑':'↓'}</button>)}
          <label>{i+1}. {t('adım','step')} <select style={{maxWidth:'100%'}} value={step.action}
            onChange={e => setSteps(steps.map((s,j)=>j===i ? {...s,action:e.target.value}:s))}>
            {actions.map(a => <option key={a}>{a}</option>)}</select></label>
          {data.products && <label>{data.products[step.action]} · {t('Erişim hatası simüle et','Simulate unavailable product')}
            <input type="checkbox" checked={!!step.unavailable} onChange={e=>{
              setPreview(undefined)
              setSteps(steps.map((s,j)=>j===i ? {...s,unavailable:e.target.checked}:s))
            }}/>
          </label>}
          <label>{t('Süre (sn)','Duration (s)')} <input type="number" required min={1} max={300} value={step.seconds || ''}
            onChange={e => setSteps(steps.map((s,j)=>j===i ? {...s,seconds:Number(e.target.value)}:s))}/></label>
          <button type="button" disabled={steps.length===1} onClick={()=>{setPreview(undefined); setIds(ids.filter((_,j)=>i!==j)); setSteps(steps.filter((_,j)=>i!==j))}}>{t('Sil','Remove')}</button>
        </div>)}
        <button type="button" disabled={steps.length>=8} onClick={()=>{setPreview(undefined); setIds([...ids,next.current++]); setSteps([...steps,{action:actions[1],seconds:10}])}}>{t('Adım ekle','Add step')}</button>
        <button id="soar-preview">{t('Önizle','Preview')}</button>
        {counts && <aside aria-live="polite">
          <strong>{t("Simülasyon özeti","Simulation summary")}</strong>
          <p>{t("Tamamlanan","Completed")} {counts.simulated} · {t("Atlanan","Skipped")} {counts.skipped} · {t("Başarısız","Failed")} {counts.failed} · {t("Zaman aşımı","Timeout")} {counts.timeout}</p>
          {counts.simulated + counts.timeout + counts.failed === 0 ? t("Hiçbir örnek eşleşmedi. Tetikleyiciyi, kapsamı ve eşiği kontrol edin.","No samples matched. Check the trigger, scope and threshold.")
            : counts.timeout ? t("Toplam adım süresini geçerlilik süresiyle karşılaştırın.","Compare cumulative step time with the validity period.")
            : counts.failed ? t("Başarısız adımı ve geri alma sırasını inceleyin.","Review the failed step and compensation order.")
            : t("Yalnızca örnekler değerlendirildi.","Only samples were evaluated.")}
        </aside>}
        {preview && Object.entries(preview).map(([sample,run])=><div key={sample}>{sample}{evidence(run,true)}</div>)}
        <button>{t('Sürüm öner','Propose version')}</button>
      </fieldset>
    </form>}
    {data && <h2>{t('Sürüm geçmişi','Version history')}</h2>}
    {data && !writeDisabled && data.versions.length===0 && <p>{t('Henüz sürüm yok.','No versions yet.')}</p>}
    {data && [...data.versions].reverse().map(v => {
      const path = '/' + v.book + '/' + v.version
      const local = v.requires_approval === false
      const active = !v.cancelled_by && !v.revoked_by && latest(v.book) === v && Date.parse(v.expires)>Date.now()
      return <article key={path}>
        <h3>{v.book} v{v.version} · {v.source} · {v.cancelled_by?t("İptal edildi","Cancelled"):v.revoked_by?t('Onay geri alındı','Approval revoked'):!active?t('Pasif','Inactive'):local?t("Yerel","Local"):v.approved_by?t('Onaylı','Approved'):t('Onay bekliyor','Pending approval')}</h3>
        <p>{v.trigger} · {v.scope} · {t('puan','score')} ≥ {v.minimum} · {t('Bitiş','Expires')} {new Date(v.expires).toLocaleString()}</p>
        <ol>{v.steps.map((s,i)=><li key={i}>{data.products?.[s.action]} {s.action} · {s.seconds} {t('sn','s')}
          {s.unavailable && t(' · Erişim hatası',' · Unavailable')}</li>)}</ol>
        {active && data.write && (data.approve || data.actor===v.author) &&
          <button disabled={writeDisabled} onClick={()=>refresh(path+'/cancel',{})}>{t('İptal et','Cancel')}</button>}
        {active && !local && !v.approved_by && data.approve && data.actor!==v.author &&
          <button disabled={writeDisabled} onClick={()=>refresh(path+'/approve',{})}>{t('Onayla','Approve')}</button>}
        {active && data.approve && v.approved_by &&
          <button disabled={writeDisabled} onClick={()=>refresh(path+'/revoke',{})}>{t('Onayı geri al','Revoke approval')}</button>}
        {Object.entries(data.samples).map(([sample,info])=>{
          const run = v.runs[sample]
          return <div key={sample}>
            {sample} · {info.join(' / ')} {' '}
            {run ? evidence(run) : active && data.write && (local || v.approved_by) &&
              <button disabled={writeDisabled} onClick={()=>refresh(path+'/simulate',{sample})}>{t('Simüle et','Simulate')}</button>}
            {run?.status==='simulated' && data.write && (data.approve || (local && data.actor===v.author)) &&
              <button disabled={writeDisabled} onClick={()=>refresh(path+'/rollback',{sample})}>{t('Simülasyonu geri al','Roll back simulation')}</button>}
          </div>
        })}
        <details><summary>{t('Denetim','Audit')}</summary>{v.audit.map((a,i)=>
          <p key={i}>{a.at} · {a.actor} · {a.action} {a.sample}
            {a.attempts?.map((item,j)=><span key={j}><br/>{item.product} · {item.action} · {item.status}</span>)}
          </p>)}</details>
      </article>
    })}
  </section>
}
