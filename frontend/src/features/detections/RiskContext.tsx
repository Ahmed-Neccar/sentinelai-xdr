import type { Language } from '../../i18n'
import type { DetectionDetail } from '../../services/detections'

type Context = Pick<DetectionDetail, 'score' | 'score_kind' | 'model_version' | 'evidence_events'>

export function RiskContext({ detail, language }: { detail: Context; language: Language }) {
  const tr = language === 'tr'
  const scored = typeof detail.score === 'number' && Number.isFinite(detail.score) && detail.score >= 0
  return <section>
    <h3 className="forensic-h">{tr ? 'Risk göstergesinin kaynağı' : 'Risk indicator source'}</h3>
    {scored ? <p>
      {tr ? 'Algılayıcı puanı' : 'Detector score'} · {detail.score}
      {detail.score_kind && ' · ' + detail.score_kind}
      {detail.model_version && ' · ' + detail.model_version}
    </p> : <p>{tr
      ? 'Sayısal puan yok. Gösterge önem düzeyinden hesaplandı.'
      : 'No numeric score is available. The indicator uses the severity level.'}</p>}
    <p>{tr ? 'Gösterge tek başına bir ihlali doğrulamaz.' : 'The indicator alone cannot confirm a compromise.'}</p>
    {!detail.evidence_events?.length && <p>{tr ? 'İncelenecek bağlı olay yok.' : 'No linked events are available for review.'}</p>}
  </section>
}
