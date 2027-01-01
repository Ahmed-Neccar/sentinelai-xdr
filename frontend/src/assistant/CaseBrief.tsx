import { caseReview, type Finding } from './caseReview'

function focusSource(button: HTMLButtonElement, id: string) {
  const owner = button.closest('[role="dialog"]')
  const target = button.ownerDocument.getElementById(id)
  if (owner && target?.closest('[role="dialog"]') === owner) target.focus()
}

/** The analyst can inspect the sources without leaving the current case.
 * Reuse the case's existing GET and withhold guidance while it is stale. */
export default function CaseBrief({findings, language, stale}:{
  findings:Finding[] | null; language:'tr'|'en'; stale:boolean
}) {
  const t = (tr:string,en:string) => language==='tr' ? tr : en
  if (stale) return <p>{t('İnceleme önerisi için güncel vaka ayrıntıları gerekiyor.',
    'Review guidance needs current case details.')}</p>
  const review = caseReview(findings)
  if (review.state === 'empty') return <p>{t('İncelenecek bağlı bulgu yok.', 'No linked findings to review.')}</p>
  if (review.state === 'incomplete') return <p>{t('Bağlı kanıtlar eksik. Vakayı yenileyin.',
    'Linked evidence is incomplete. Refresh the case.')}</p>
  if (review.state === 'conflict') return <p role="alert">{t(
    'Aynı olayın kayıtları tutarsız. Karşılaştırmadan önce kaynağı doğrulayın.',
    'Records for the same event conflict. Verify the source before comparing findings.')}</p>
  const {first,pair,shared,total,withoutEvents,unknown} = review
  const levels = language==='tr' ? ['Kritik','Yüksek','Orta','Düşük','Bilgi','Bilgi']
    : ['Critical','High','Medium','Low','Info','Info']
  return <section className="case-section" style={{overflowWrap:'anywhere'}}>
    <h3>{t('Önce neyi incelemeliyim?', 'What should I review first?')}</h3>
    <p>{t('Yalnızca bu vakadaki kayıtlar kullanıldı. Öneri, vaka önceliğini değiştirmez.',
      'Based only on the records in this case. This suggestion does not change case priority.')}</p>
    {unknown>0 && <p>{t('Önem düzeyi bilinmeyen ve sıralamaya alınmayan bulgu sayısı',
      'Findings excluded from ranking due to unknown severity')} · {unknown}</p>}
    {first && <>
      <p>{t('Bilinen en yüksek önem düzeyi', 'Highest known severity')} · {levels[first.level]}.
        {' '}{t('Eşitlikte daha fazla ortak olayı olan bulgu önce gelir.',
        'Ties favor the finding with more shared events.')}</p>
      <button type="button" className="secondary" style={{maxWidth:'100%',whiteSpace:'normal',overflowWrap:'anywhere'}}
        onClick={e=>focusSource(e.currentTarget,'case-finding-'+first.item.id)}>
        {t('Bulguya git','Go to finding')} {first.index+1} · <bdi data-no-translate="">{first.item.title}</bdi>
      </button>
    </>}
    {withoutEvents>0 && <p>{t('Bağlı olayı olmayan bulgular', 'Findings without linked events')} · {withoutEvents}.
      {' '}{t('Bu bulguların kanıt bağlantılarını kontrol edin.', 'Check the evidence links for these findings.')}</p>}
    {total>0 && <p>{t('Birden fazla bulguda görülen benzersiz olaylar', 'Unique events shared across findings')} · {shared} / {total}</p>}
    {pair && <div>
      <p>{t('Aynı olayı iki bulguda karşılaştırın. Ortak kanıt tek başına nedenselliği göstermez.',
        'Compare the same event in two findings. Shared evidence alone does not establish causality.')}</p>
      <div style={{display:'flex',gap:8,flexWrap:'wrap'}}>
        {[pair.anchor,pair.other].map(row=><button type="button" key={row.item.id} className="secondary"
          onClick={e=>focusSource(e.currentTarget,'case-event-'+row.item.id+'-'+pair.eventId)}>
          {t('Ortak olay · Bulgu', 'Shared event · Finding')} {row.index+1}
        </button>)}
      </div>
    </div>}
  </section>
}
