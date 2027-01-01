import {localDate} from './format'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Bell, RefreshCw } from 'lucide-react'
import { translate, type Language } from './i18n'

type Row = Record<string, any>
type User = { roles: string[] }

const KIND_LABEL: Record<string, string> = {
  webhook: 'Generic webhook',
  slack: 'Slack-compatible webhook',
  teams: 'Microsoft Teams',
  email: 'SendGrid',
  telegram: 'Telegram bot',
}

export default function Notifications({
  user,
  language,
  setError,
  apiRequest,
}: {
  user: User
  language: Language
  setError: (message: string) => void
  apiRequest: (path: string, init?: RequestInit) => Promise<any>
}) {
  const t = (value: string) => translate(value, language)
  const [items, setItems] = useState<Row[]>([])
  const revision=useRef(0)
  const activePoll=useRef<{controller:AbortController;timer:number}|null>(null)
  const [snapshot,setSnapshot]=useState<'loading'|'ready'|'failed'>('loading')
  const [kind, setKind] = useState('slack')
  const [name, setName] = useState('')
  const [target, setTarget] = useState<Record<string, string>>({})
  const [minSeverity, setMinSeverity] = useState('high')
  const [includeSummary, setIncludeSummary] = useState(false)
  const [busy, setBusy] = useState(false)
  const [queued, setQueued] = useState<Set<string>>(() => new Set())
  const [receipts,setReceipts] = useState<Record<string,string>>({})
  const tr = language === 'tr'
  const canManage = user.roles.includes('administrator')

  const load = useCallback(async (force = true) => {
    if (!force && (document.hidden || activePoll.current)) return
    const id=++revision.current
    if (activePoll.current) {
      window.clearTimeout(activePoll.current.timer)
      activePoll.current.controller.abort()
    }
    const controller=new AbortController()
    const timer=window.setTimeout(()=>controller.abort(),12_000)
    activePoll.current={controller,timer}
    try {
      const rows=await apiRequest('/notification-channels',{signal:controller.signal})
      if(id!==revision.current)return
      controller.signal.throwIfAborted()
      if(!Array.isArray(rows))throw Error()
      setItems(rows)
      setSnapshot('ready')
    } catch {
      if(id===revision.current)setSnapshot('failed')
    } finally {
      window.clearTimeout(timer)
      if(activePoll.current?.controller===controller)activePoll.current=null
    }
  }, [apiRequest])

  useEffect(() => {
    const poll=()=>{void load(false)}
    poll()
    const timer=window.setInterval(poll,15000)
    document.addEventListener('visibilitychange',poll)
    return () => {
      revision.current++
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange',poll)
      if(activePoll.current){
        window.clearTimeout(activePoll.current.timer)
        activePoll.current.controller.abort()
        activePoll.current=null
      }
    }
  }, [load])

  const targetFields = kind === 'email'
    ? [['from', tr?'Gönderen':'Sender', true], ['to', tr?'Alıcı':'Recipient', true], ['api_key', tr?'SendGrid API anahtarı':'SendGrid API key', true]]
    : kind === 'telegram'
    ? [['bot_token', 'Bot token', true], ['chat_id', 'Chat ID', true]]
    : kind === 'webhook'
      ? [['url', 'Webhook URL (https)', true], ['signing_secret', 'Signing secret (optional)', false]]
      : [['url', 'Webhook URL (https)', true]]

  async function run(action: () => Promise<unknown>, fallback: string) {
    setBusy(true)
    try {
      await action()
      await load()
    } catch (error) {
      setError(error instanceof Error ? error.message : fallback)
    } finally {
      setBusy(false)
    }
  }

  function create(event: React.FormEvent) {
    event.preventDefault()
    void run(async () => {
      await apiRequest('/notification-channels', {
        method: 'POST',
        body: JSON.stringify({
          name,
          kind,
          target: Object.fromEntries(Object.entries(target).filter(([, value]) => value)),
          min_severity: minSeverity,
          include_summary: includeSummary,
        }),
      })
      setName('')
      setTarget({})
    }, 'Unable to save notification channel')
  }

  const patch = (item: Row, body: Row) => run(
    () => apiRequest(`/notification-channels/${item.id}`, { method: 'PATCH', body: JSON.stringify(body) }),
    'Unable to update notification channel',
  )
  function test(item: Row) {
    if(!canManage||snapshot!=='ready'||!item.enabled||busy)return
    const prompt = tr ? 'Bu kanala gerçek bir test mesajı gönderilsin mi?' : 'Send a real test message to this channel?'
    if (!window.confirm(item.name + ' · ' + prompt)) return
    void run(async () => {
      const response = await apiRequest(`/notification-channels/${item.id}/test`, { method: 'POST' })
      if (response?.channel_id !== item.id || response.status !== 'queued') {
        throw new Error(tr ? 'Kuyruk kaydı doğrulanamadı.' : 'Could not verify queue acceptance.')
      }
      // Channel totals include unrelated findings. They cannot identify a test delivery.
      setReceipts(previous=>({...previous,[item.id]:typeof response.delivery_id==='string'?response.delivery_id:''}))
      setQueued(previous => new Set(previous).add(item.id))
    }, tr ? 'Test mesajı sıraya alınamadı.' : 'Unable to queue test notification')
  }
  function remove(item: Row) {
    if (!window.confirm(t('Delete this channel? Its stored destination and delivery history will be erased.'))) return
    void run(
      () => apiRequest(`/notification-channels/${item.id}`, { method: 'DELETE' }),
      'Unable to delete notification channel',
    )
  }

  const date = (value?: string) => value
    ? localDate(value, language)
    : '—'
  const knownCount = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
  const shownCount = (value: unknown) => knownCount(value) ? value : '—'
  const state = (item: Row) => {
    if (!item.enabled) return ['disabled', 'Paused']
    if (item.last_error) return ['processing', 'Delivery problem']
    if (typeof item.last_success_at === 'string' && Number.isFinite(Date.parse(item.last_success_at))) return ['completed', 'Previous successful send recorded']
    if (knownCount(item.failed) && item.failed > 0 || knownCount(item.pending) && item.pending > 0) return ['processing', 'Last delivery outcome unknown.']
    if (knownCount(item.sent) && item.sent > 0) return ['disabled', 'Send history exists. Last success time unknown.']
    if (![item.sent,item.pending,item.failed].every(knownCount)) return ['disabled','Delivery history could not be verified.']
    return ['disabled', 'Not tested yet']
  }

  return (
    <div className="content">
      <div className="heading">
        <div className="eyebrow">{t('ALERT DELIVERY')}</div>
        <h1>{t('Notifications')}</h1>
        <p>{t('Send a short message to your team when a new finding reaches the severity you choose.')}</p>
      </div>

      <section className="panel guide">
        <div className="panel-head">
          <div>
            <h2>{t('What is sent')}</h2>
            <p>{t('Each message contains the finding title, severity, rule, and the finding and case IDs. Findings are review signals, not confirmation of compromise.')}</p>
          </div>
          <Bell size={18} />
        </div>
        <p>{t('The finding summary can contain addresses, host names, and account names. It is left out unless you turn it on for a channel, because the message leaves this installation.')}</p>
        <small>{t('Destinations must be public https addresses. They are encrypted here and never shown again. New findings are sent within about 30 seconds; a failed send is retried up to five times.')}</small>
      </section>

      <section className="panel preferences" aria-label={tr?'Kanal kapsamı':'Channel availability'}>
        <dl className="preference-grid">
          {['slack','telegram','teams','email'].map(channel=>{
            const rows=items.filter(item=>item.kind===channel)

            const title=channel==='email'?(tr?'E-posta':'Email'):channel[0].toUpperCase()+channel.slice(1)
            return <div key={channel}><dt>{title}</dt><dd>
              {snapshot!=='ready'?'—':rows.length===0?(tr?'Yapılandırılmadı':'Not configured')
                :rows.filter(row=>row.enabled).length+' / '+rows.length+(tr?' etkin':' enabled')}
            </dd></div>
          })}
        </dl>
      </section>
      {canManage && <form className="panel preferences" onSubmit={create}>
        <div className="panel-head"><div><h2>{t('Add notification channel')}</h2><p>{t('Create the incoming webhook or bot in your chat tool first, then paste its address here.')}</p></div></div>
        <div className="preference-grid">
          <label>{t('Channel name')}<input required maxLength={200} value={name} onChange={event => setName(event.target.value)} /></label>
          <label>{t('Channel type')}<select value={kind} onChange={event => { setKind(event.target.value); setTarget({}) }}>
            {Object.entries(KIND_LABEL).map(([value, label]) => <option key={value} value={value}>{value==='email'?(tr?'E-posta (SendGrid)':'Email (SendGrid)'):t(label)}</option>)}
          </select></label>
          {targetFields.map(([key, label, required]) => <label key={key as string}>{t(label as string)}<input type="password" autoComplete="new-password" required={required as boolean} value={target[key as string] || ''} onChange={event => setTarget(current => ({ ...current, [key as string]: event.target.value }))} /></label>)}
          <label>{t('Notify from severity')}<select value={minSeverity} onChange={event => setMinSeverity(event.target.value)}>
            {['low', 'medium', 'high', 'critical'].map(value => <option key={value} value={value}>{t(value)}</option>)}
          </select></label>
          <label><span><input type="checkbox" checked={includeSummary} onChange={event => setIncludeSummary(event.target.checked)} /> {t('Include the finding summary in messages')}</span></label>
        </div>
        <button className="primary" disabled={busy || !name.trim()}>{busy ? t('Saving…') : t('Save channel')}</button>
      </form>}

      <section className="panel data-panel">
        <div className="panel-head"><div><h2>{t('Configured channels')}</h2><p>{t('Status reflects recorded delivery history; not a live delivery check.')}</p></div><button className="icon-button" aria-label={t('Refresh')} onClick={() => void load()}><RefreshCw size={16} /></button></div>
        {snapshot==='failed' && <p role="alert">{items.length
          ? (tr?'Yenileme başarısız. Önceki kanal bilgileri gösteriliyor.':'Refresh failed. Showing the previous channel snapshot.')
          : (tr?'Kanallar alınamadı. Yeniden deneyin.':'Channels unavailable. Retry.')}</p>}
        {snapshot==='loading' && <p>{tr?'Kanallar yükleniyor…':'Loading channels…'}</p>}
        {items.length ? <div className="table-wrap" role="region" tabIndex={0} aria-label={t('Notifications')} style={{maxWidth:'100%',overflowX:'auto'}}><table><thead><tr><th>{t('CHANNEL')}</th><th>{t('STATUS')}</th><th>{t('NOTIFIES FROM')}</th><th>{t('LAST SUCCESS')}</th><th>{t('DELIVERIES')}</th>{canManage && <th>{t('ACTIONS')}</th>}</tr></thead><tbody>
          {items.map(item => { const [cls, label] = state(item); return <tr key={item.id}>
            <td><b>{item.name}</b><small>{t(KIND_LABEL[item.kind] || item.kind)}</small><small>{t(item.include_summary ? 'Summary included' : 'Summary left out')}</small></td>
            <td><span className={`status ${cls}`}>{t(label)}</span>{item.last_error && <small>{t(item.last_error)}</small>}<span role="status" aria-atomic="true">{canManage && receipts[item.id] ? <Receipt key={receipts[item.id]} id={receipts[item.id]} channel={item.id} request={apiRequest} tr={tr}/> : queued.has(item.id) && <small>{tr
              ? 'Son test isteği sıraya alındı. Kanal toplamlarından testin teslimi doğrulanamaz.'
              : 'Last test request queued. Channel totals cannot confirm its delivery.'}</small>}</span></td>
            <td>{canManage ? <select value={item.min_severity} disabled={busy || snapshot!=='ready'} aria-label={t('Notify from severity')} onChange={event => void patch(item, { min_severity: event.target.value })}>
              {['low', 'medium', 'high', 'critical'].map(value => <option key={value} value={value}>{t(value)}</option>)}
            </select> : t(item.min_severity)}</td>
            <td>{date(item.last_success_at)}</td>
            <td>{shownCount(item.sent)} {t('sent')} · {shownCount(item.pending)} {t('waiting')} · {shownCount(item.failed)} {t('failed')}</td>
            {canManage && <td><div className="sensor-registry-actions"><button className="secondary" disabled={busy || snapshot!=='ready' || !item.enabled} onClick={() => void test(item)}>{t('Send test')}</button><button className="secondary" disabled={busy || snapshot!=='ready'} onClick={() => void patch(item, { enabled: !item.enabled })}>{item.enabled ? t('Pause') : t('Enable')}</button><button className="secondary" disabled={busy || snapshot!=='ready'} onClick={() => remove(item)}>{t('Delete')}</button></div></td>}
          </tr> })}
        </tbody></table></div> : snapshot==='ready' && <p>{t('No notification channels configured yet.')}</p>}
      </section>
    </div>
  )
}


export function DeliveryFeedback({ pending, result, language }: {
  pending: boolean
  result?: string
  language: Language
}) {
  const failure = 'Test message failed: '
  const t = (text: string) => translate(text, language)
  const state = pending ? 'pending' : result === 'Test message delivered.' ? 'success' : 'error'
  const message = pending ? t('Test message queued; waiting for the result…')
    : result?.startsWith(failure) ? t(failure) + result.slice(failure.length)
    : result ? t(result) : ''
  return <span role="status" aria-atomic="true">
    {message && <small key={state} className="delivery-feedback" data-state={state}>{message}</small>}
  </span>
}


function Receipt({id,channel,request,tr}:{
  id:string,channel:string,request:(path:string)=>Promise<any>,tr:boolean
}) {
  const [status,setStatus]=useState('pending')
  const [retry,setRetry]=useState(0)
  useEffect(()=>{
    let active=true
    let timer:number|undefined
    async function check(){
      try {
        const row=await request('/notification-channels/'+encodeURIComponent(channel)+'/tests/'+encodeURIComponent(id))
        if(!active)return
        if(row?.delivery_id!==id || row.channel_id!==channel || !['pending','sent','failed'].includes(row.status))throw Error()
        setStatus(row.status)
        if(row.status==='pending')timer=window.setTimeout(check,5000)
      } catch {
        if(active)setStatus('unknown')
      }
    }
    void check()
    return ()=>{active=false;window.clearTimeout(timer)}
  },[channel,id,request,retry])
  return <small style={{overflowWrap:'anywhere'}}>Test {id} · {
    status==='sent' ? (tr?'Sağlayıcı kabul etti. Alıcı teyidi yok.':'Provider accepted. Recipient unconfirmed.')
    : status==='failed' ? (tr?'Gönderim başarısız.':'Delivery failed.')
    : status==='pending' ? (tr?'Kuyrukta':'Pending')
    : <button onClick={()=>setRetry(value=>value+1)}>{tr?'Durum bilinmiyor. Yeniden dene':'Status unknown. Retry'}</button>
  }</small>
}
