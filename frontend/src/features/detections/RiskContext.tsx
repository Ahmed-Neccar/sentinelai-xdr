import type { Language } from '../../i18n'
import type { DetectionDetail } from '../../services/detections'

type Context = Pick<DetectionDetail, 'linked_events' | 'evidence' | 'rule_id' | 'rule_version' | 'score' | 'score_kind' | 'model_version' | 'evidence_events'>

export function RiskContext({ detail, language }: { detail: Context; language: Language }) {
  const tr = language === 'tr'
  const scored = typeof detail.score === 'number' && Number.isFinite(detail.score)
  const forest = detail.score_kind === 'isolation_forest_decision_function'
  const threshold = detail.evidence?.threshold
  const available = new Set(detail.evidence_events?.map(e=>e.id))
  const missing = new Set(detail.linked_events?.filter(id=>!available.has(id))).size
  return <section>
    <h3 className="forensic-h">{tr ? 'Risk göstergesinin kaynağı' : 'Risk indicator source'}</h3>
    {detail.rule_id && <p>{tr?'Eşleşen kural':'Matched rule'} · {detail.rule_id}{detail.rule_version!=null && ' v'+detail.rule_version}</p>}
    {forest && <p>Isolation Forest · {tr?'Düşük puan daha sıra dışı bir örneği gösterir. Puan olasılık değildir.':'Lower scores indicate more unusual observations. The score is not a probability.'}</p>}
    {forest && <p>{Number.isFinite(threshold) ?
      (tr?'Eşik':'Threshold')+' · '+threshold+(scored && detail.score!<threshold ? (tr?' · Puan eşiğin altında.':' · Score below threshold.'):'')
      : (tr?'Karar eşiği eksik.':'Decision threshold unavailable.')}</p>}
    {forest && !detail.model_version && <p>{tr?'Model sürümü eksik.':'Model version unavailable.'}</p>}
    {scored ? <p>
      {tr ? 'Algılayıcı puanı' : 'Detector score'} · {detail.score}
      {detail.score_kind && ' · ' + detail.score_kind}
      {detail.model_version && ' · ' + detail.model_version}
    </p> : forest ? <p>{tr ? 'Karar puanı eksik.' : 'Decision score unavailable.'}</p> : <p>{tr
      ? 'Sayısal puan yok. Gösterge önem düzeyinden hesaplandı.'
      : 'No numeric score is available. The indicator uses the severity level.'}</p>}
    <p>{tr ? 'Gösterge tek başına bir ihlali doğrulamaz.' : 'The indicator alone cannot confirm a compromise.'}</p>
    {missing>0 && <p>{tr?'Ayrıntısı eksik bağlı olay':'Linked events without details'} · {missing}</p>}
    {!detail.evidence_events?.length && <p>{tr ? 'İncelenecek bağlı olay yok.' : 'No linked events are available for review.'}</p>}
  </section>
}
