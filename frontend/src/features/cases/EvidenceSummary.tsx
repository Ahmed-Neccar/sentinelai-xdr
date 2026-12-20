import type { Language } from '../../i18n'

type Finding = { id: string; title: string; events?: { id: string }[] }

export function EvidenceSummary({ findings = [], language }: { findings?: Finding[]; language: Language }) {
  const tr = language === 'tr'
  const events = new Set(findings.flatMap(f=>f.events?.map(e=>e.id).filter(Boolean) ?? []))
  const missing = findings.filter(f=>!f.events?.some(e=>e.id)).length
  return <section className="case-section">
    <h3>{tr?'Kanıt özeti':'Evidence summary'}</h3>
    <p>{tr?'Bağlı bulgular':'Linked findings'} · {findings.length} / {tr?'Benzersiz olaylar':'Unique events'} · {events.size}</p>
    {!events.size ? <p role="status">{tr?'Olay özeti için yeterli kanıt yok.':'Insufficient evidence for an event summary.'}</p> :
      missing>0 && <p role="status">{tr?'Bağlı olayı eksik bulgular':'Findings without linked events'} · {missing}</p>}
    {findings.length>0 && <details>
      <summary>{tr?'Kaynaklara git':'Go to sources'}</summary>
      <ol>{findings.map(f=><li key={f.id}>
        <button type="button" className="secondary" style={{maxWidth:'100%',whiteSpace:'normal',overflowWrap:'anywhere'}}
          onClick={e=>{
            const target=document.getElementById('case-finding-'+f.id)
            if (target && target.closest('[role="dialog"]')===e.currentTarget.closest('[role="dialog"]')) target.focus()
          }}>{f.title} · {f.id.slice(0,8)}</button>
      </li>)}</ol>
    </details>}
  </section>
}
