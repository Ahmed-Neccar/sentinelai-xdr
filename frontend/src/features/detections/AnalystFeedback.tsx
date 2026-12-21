import { useState } from 'react'
import type { Language } from '../../i18n'
import { api } from '../../services/http'
import type { DetectionDetail } from '../../services/detections'

export function AnalystFeedback({detail, language, canWrite}: {
  detail: DetectionDetail; language: Language; canWrite: boolean
}) {
  const tr = language === 'tr'
  const cases = detail.related_cases ?? []
  const [caseId, choose] = useState(cases.length === 1 ? cases[0].id : '')
  const [verdict, setVerdict] = useState('')
  const [note, setNote] = useState('')
  const [state, setState] = useState<'idle'|'saving'|'saved'|'failed'>('idle')
  const busy = state === 'saving'
  const selected = cases.find(c=>c.id===caseId)
  async function save() {
    if (!canWrite || !selected || !verdict || busy) return
    setState('saving')
    try {
      const body = ['[Finding '+detail.id+'] '+verdict, note.trim()].filter(Boolean).join('\n')
      await api('/cases/'+encodeURIComponent(selected.id)+'/comments',{method:'POST',body:JSON.stringify({body})})
      setState('saved')
      setNote('')
      setVerdict('')
    } catch { setState('failed') }
  }
  return <section style={{padding:16,overflowWrap:'anywhere'}}>
    <h3>{tr?'Analist geri bildirimi':'Analyst feedback'}</h3>
    {!cases.length ? <p role="status">{tr?'Not eklemek için bağlı vaka gerekiyor.':'A linked case is required to add a note.'}</p> :
      !canWrite ? <p>{tr?'Vaka notları için salt okunur erişim.':'Read-only access to case notes.'}</p> :
      <form style={{display:'grid',gap:15}} onSubmit={e=>{e.preventDefault();void save()}}>
        <p>{tr?'Geri bildirim seçilen vakada ekip notu olarak saklanır. Modeli eğitmez.':'Feedback is shared as a note on the selected case. It does not train the model.'}</p>
        <label>{tr?'Bağlı vaka':'Linked case'}
          <select required disabled={busy} style={{width:'100%'}} value={caseId} onChange={e=>{choose(e.target.value);setState('idle')}}>
            <option value="">{tr?'Vaka seçin':'Choose a case'}</option>
            {cases.map(c=><option key={c.id} value={c.id}>{c.title} · {c.id.slice(0,8)}</option>)}
          </select>
        </label>
        <label>{tr?'Değerlendirme':'Assessment'}
          <select required disabled={busy} style={{width:'100%'}} value={verdict} onChange={e=>{setVerdict(e.target.value);setState('idle')}}>
            <option value="">{tr?'Değerlendirme seçin':'Choose assessment'}</option>
            <option value="relevant">{tr?'İlgili bulgu':'Relevant finding'}</option>
            <option value="false_positive">{tr?'Yanlış alarm':'False positive'}</option>
            <option value="insufficient_evidence">{tr?'Kanıt yetersiz':'Insufficient evidence'}</option>
          </select>
        </label>
        <label>{tr?'Not (isteğe bağlı)':'Note (optional)'}
          <textarea style={{width:'100%'}} disabled={busy} rows={3} maxLength={1000} value={note} onChange={e=>{setNote(e.target.value);setState('idle')}}/>
        </label>
        <button className="primary" disabled={!selected||!verdict||busy}>{busy?(tr?'Kaydediliyor…':'Saving…'):(tr?'Vakaya not ekle':'Add case note')}</button>
        {state==='saved'&&<p role="status">{tr?'Not eklendi':'Note added'} · {selected?.title}</p>}
        {state==='failed'&&<p role="alert">{tr?'Kaydetme doğrulanamadı. Tekrar denemeden önce vaka notlarını kontrol edin.':'Save could not be confirmed. Check case notes before retrying.'}</p>}
      </form>}
  </section>
}
