import { translate, type Language } from '../../i18n'

type Props = { evidence?: Record<string, unknown>; language: Language }

export function RuleEvidence({ evidence, language }: Props) {
  const entries = Object.entries(evidence ?? {}).filter(([key]) => !/(^|_)ids?$/.test(key))
  if (!entries.length) {
    return <p role="status" className="muted-note">{translate('No extra evidence was recorded.', language)}</p>
  }
  return (
    <dl className="evidence-list">
      {entries.map(([key, value]) => (
        <div key={key}>
          <dt>{key.replace(/_/g, ' ')}</dt>
          <dd><code>{typeof value === 'object' ? JSON.stringify(value) : String(value)}</code></dd>
        </div>
      ))}
    </dl>
  )
}
