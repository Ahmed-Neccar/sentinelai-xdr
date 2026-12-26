import type { Language } from '../../i18n'

const time = '2026-01-01T12:00:00Z'
const examples = new Map<string, object>([
  ['aws_cloudtrail', { eventTime: time, eventSource: 's3.amazonaws.com', eventName: 'ListBuckets' }],
  ['azure_activity', { eventTimestamp: time, operationName: { value: 'Microsoft.Compute/virtualMachines/read' }, status: { value: 'Succeeded' } }],
  ['gcp_audit', {timestamp:time,protoPayload:{serviceName:'compute.googleapis.com',methodName:'v1.compute.instances.list'}}],
  ['entra_signin', { createdDateTime: time, appDisplayName: 'Demo', userPrincipalName: 'demo@example.test', status: { errorCode: 0 } }],
])

export function sampleStats(provider: string, replay: boolean) {
  const event = examples.get(provider)
  if (!event) return {}
  const batch = replay ? [event, event] : [event]
  const accepted = new Set(batch.map(row => JSON.stringify(row))).size
  return { accepted, duplicates: batch.length - accepted, quarantined: 0 }
}

export default function SourcePreview({ provider, language }: { provider: string; language: Language }) {
  const example = examples.get(provider)
  if (!example) return null
  return <details>
    <summary style={{ cursor: 'pointer' }}>
      {language === 'tr' ? 'Örnek kaydı önizle' : 'Preview sample record'}
    </summary>
    <p>{language === 'tr' ? 'Bu örnek sentetiktir. Önizleme bulut hesabınıza bağlanmaz.' : 'This synthetic preview makes no connection to your cloud account.'}</p>
    <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{JSON.stringify(example, null, 2)}</pre>
  </details>
}
