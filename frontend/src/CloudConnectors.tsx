import {localDate} from './format'
import { Counts, JobSummary, recentJobs } from './features/sources/Flow'
import SourcePreview, { sampleStats } from './features/sources/SourcePreview'
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Cloud, RefreshCw } from 'lucide-react'
import { translate, type Language } from './i18n'

type Row = Record<string, any>
type User = { roles: string[] }

export default function CloudConnectors({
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
  const [provider, setProvider] = useState('aws_cloudtrail')
  const [editingId, setEditingId] = useState('')
  const [name, setName] = useState('')
  const [config, setConfig] = useState<Record<string, string>>({ region: 'us-east-1' })
  const [credentials, setCredentials] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  const tr = language === 'tr'
  const [step, setStep] = useState(1)
  const [sample, setSample] = useState(false)
  const [replayed, setReplayed] = useState(false)
  const [enabled, setEnabled] = useState(true)
  const [notice, setNotice] = useState('')
  const [saveFailed, setSaveFailed] = useState(false)
  const [jobs, setJobs] = useState<ReturnType<typeof recentJobs> | null>(null)
  const [state, setState] = useState<'loading'|'ok'|'failed'>('loading')
  const revision = useRef(0)
  const heading = useRef<HTMLHeadingElement>(null)
  const focusStep = useRef(false)
  useLayoutEffect(() => {
    if (focusStep.current) {
      heading.current?.focus()
      focusStep.current = false
    }
  })
  const move = (next: number) => {
    focusStep.current = true
    setStep(next)
    setSaveFailed(false)

  }
  const reset = () => {
    setName('')
    setEditingId('')
    changeProvider('aws_cloudtrail')
    setEnabled(true)
    setSample(false)
    setReplayed(false)
    move(1)
  }
  const canManage = user.roles.includes('administrator')

  const load = useCallback(async () => {
    const id = ++revision.current
    try {
      const connectors = await apiRequest('/cloud-connectors')
      if (id !== revision.current) return
      setItems(connectors)
      setState('ok')
      if (!connectors.length) { setJobs(null); return }
    } catch {
      if (id === revision.current) setState('failed')
      return
    }
    try {
      const [sources, imports] = await Promise.all([
        apiRequest('/data-sources?page_size=100'), apiRequest('/ingest/jobs?page_size=100'),
      ])
      if (id === revision.current) setJobs(recentJobs(sources.items, imports.items))
    } catch {
      if (id === revision.current) setJobs(null)
    }
  }, [apiRequest])

  useEffect(() => {
    void load()
    const timer = window.setInterval(() => void load(), 15000)
    return () => window.clearInterval(timer)
  }, [load])

  const configFields = provider === 'aws_cloudtrail'
    ? [['region', 'AWS region']]
    : provider === 'gcp_audit'
      ? [['project_id', tr?'Proje kimliği':'Project ID'], ['client_email', tr?'Hizmet hesabı e-postası':'Service account email']]
    : provider === 'azure_activity'
      ? [['tenant_id', 'Microsoft tenant ID'], ['client_id', 'Application ID'], ['subscription_id', 'Azure subscription ID']]
      : [['tenant_id', 'Microsoft tenant ID'], ['client_id', 'Application ID']]
  const secretFields = provider === 'aws_cloudtrail'
    ? [['access_key_id', 'Access key ID'], ['secret_access_key', 'Secret access key'], ['session_token', 'Session token (optional)']]
    : provider === 'gcp_audit' ? [['private_key',tr?'Özel anahtar (PEM)':'Private key (PEM)']]
    : [['client_secret', 'Application secret']]

  function changeProvider(value: string) {
    setReplayed(false)
    setProvider(value)
    setConfig(value === 'aws_cloudtrail' ? { region: 'us-east-1' } : {})
    setCredentials({})
  }

  function edit(item: Row) {
    setEnabled(item.enabled)
    setSample(false)
    setNotice('')
    move(1)
    setEditingId(item.id)
    setName(item.name)
    setProvider(item.provider)
    setConfig(item.config || {})
    setCredentials({})
  }

  async function create(event: React.FormEvent) {
    event.preventDefault()
    if (busy || !name.trim()) return
    setNotice('')
    if (step < 3) { move(step + 1); return }
    if (sample) {
      setNotice(tr ? 'Örnek kurulum tamamlandı. Bağlantı oluşturulmadı.' : 'Sample complete. No connector was created.')
      reset()
      return
    }
    setSaveFailed(false)
    setBusy(true)
    try {
      await apiRequest(editingId ? `/cloud-connectors/${editingId}` : '/cloud-connectors', {
        method: editingId ? 'PUT' : 'POST',
        body: JSON.stringify({
          name: name.trim(),
          enabled,
          provider,
          config,
          credentials: Object.fromEntries(Object.entries(credentials).filter(([, value]) => value)),
        }),
      })
      reset()
      setNotice(tr ? 'Kaynak kaydedildi.' : 'Source saved.')
      await load()
    } catch {
      setSaveFailed(true)
    } finally {
      setBusy(false)
    }
  }

  async function poll(id: string) {
    setBusy(true)
    try {
      await apiRequest(`/cloud-connectors/${id}/poll`, { method: 'POST' })
      await load()
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Unable to start cloud poll')
    } finally {
      setBusy(false)
    }
  }

  async function toggle(item: Row) {
    setBusy(true)
    try {
      await apiRequest(`/cloud-connectors/${item.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !item.enabled }),
      })
      await load()
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Unable to update cloud connector')
    } finally {
      setBusy(false)
    }
  }

  async function revoke(item: Row) {
    if (!window.confirm(t('Revoke this connector? Stored provider credentials will be erased and polling will stop.'))) return
    setBusy(true)
    try {
      await apiRequest(`/cloud-connectors/${item.id}`, { method: 'DELETE' })
      await load()
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Unable to revoke cloud connector')
    } finally {
      setBusy(false)
    }
  }

  const statusClass = (status: string) =>
    status === 'healthy' ? 'completed' : ['partial', 'queued', 'polling'].includes(status) ? 'processing' : 'disabled'
  const date = (value?: string) => value
    ? localDate(value, language)
    : '—'

  return (
    <div className="content">
      <div className="heading">
        <div className="eyebrow">{t('CLOUD TELEMETRY')}</div>
        <h1>{t('Cloud connectors')}</h1>
        <p>{t('Connect read-only cloud audit sources and review their last poll and ingestion health.')}</p>
      </div>

      <section className="panel guide">
        <div className="panel-head">
          <div>
            <h2>{t('Read-only collection')}</h2>
            <p>{t('SentinelAI requests audit events only. It does not modify cloud accounts or resources.')}</p>
          </div>
          <Cloud size={18} />
        </div>
        <p>{t('AWS needs CloudTrail LookupEvents. Azure Activity needs a subscription role that can read the Activity Log; built-in Monitoring Reader has broader permissions. Entra sign-ins need the AuditLog.Read.All application permission and a P1 or P2 license. The Google Cloud lab poller uses project-scoped Logging read access; actual provider permissions must be verified separately.')}</p>
        <small>{t('Cloud account credentials are encrypted in this installation. Use separate credentials for each provider and grant only the listed read permissions.')}</small>
        <p>{t('A saved connector, sample, or recorded successful poll is not proof of continuous collection or production support.')}</p>
      </section>

      {canManage && <form className="panel preferences" onSubmit={create}>
        <div className="panel-head"><div><h2>{t(editingId ? 'Update cloud source' : 'Add cloud source')}</h2><p>{t('Secrets are encrypted before storage and are never returned by the API.')}</p></div></div>
        <h3 tabIndex={-1} ref={heading}>
          {step} / 3 · {(tr ? ['Kaynak seçimi','Bağlantı ayarları','Son kontrol'] : ['Choose source','Connection settings','Review'])[step-1]}
        </h3>
        {step===1 && <>
        <div className="preference-grid">
          <label>{t('Source name')}<input required maxLength={200} value={name} onChange={event => setName(event.target.value)} /></label>
          <label>{t('Provider')}<select disabled={!!editingId} value={provider} onChange={event => changeProvider(event.target.value)}>
            <option value="aws_cloudtrail">{t('AWS CloudTrail')}</option>
            <option value="azure_activity">{t('Azure Activity Log')}</option>
            <option value="gcp_audit">Google Cloud Audit Logs</option>
            <option value="entra_signin">{t('Microsoft Entra sign-ins')}</option>
          </select></label>
        </div>
        {!editingId && <label><input type="checkbox" checked={sample} onChange={e=>{setSample(e.target.checked);setCredentials({});setReplayed(false)}}/>
          {tr?'Örnek verilerle dene (bağlantı kurulmaz)':'Use sample data (no connection)'}</label>}
        </>}
        {step===2 && (sample ? <>
          <SourcePreview provider={provider} language={language}/>
          <p>{tr?'Bir örnek kayıt alındı. Kesinti sonrası aynı kaydı yeniden gönderin.':'One sample record received. Replay it after a simulated interruption.'}</p>
          <button type="button" className="secondary" disabled={replayed} onClick={()=>setReplayed(true)}>{tr?'Tekrarı simüle et':'Simulate replay'}</button>
          <div role="status"><Counts language={language} stats={sampleStats(provider,replayed)}/></div>
        </> : <div className="preference-grid">
          {configFields.map(([key, label]) => <label key={key}>{t(label)}<input required value={config[key] || ''} onChange={event => setConfig(current => ({ ...current, [key]: event.target.value }))} /></label>)}
          {secretFields.map(([key, label]) => <label key={key}>{t(label)}{key==='private_key'
            ? <textarea required autoComplete="off" spellCheck={false} style={{maxWidth:'100%'}} value={credentials[key]||''} onChange={e=>setCredentials({...credentials,[key]:e.target.value})}/>
            : <input type="password"  autoComplete="new-password" required={key !== 'session_token'} value={credentials[key] || ''} onChange={event => setCredentials(current => ({ ...current, [key]: event.target.value }))} />}</label>)}
        </div>)}
        {step===3 && <>
          <p><b>{name}</b> · {provider} · {sample ? (tr?'Örnek':'Sample') : enabled ? (tr?'Etkin':'Enabled') : t('Paused')}</p>
          {sample ? <Counts language={language} stats={sampleStats(provider,replayed)}/> :
            configFields.map(([key,label])=><p key={key}>{t(label)} · {config[key]}</p>)}
          <SourcePreview provider={provider} language={language}/>
        </>}
        {saveFailed && <p role="alert">{tr?'Kaydedilemedi. Ayarları kontrol edip tekrar deneyin.':'Could not save. Check settings and retry.'}</p>}
        <div style={{display:'flex',gap:10,flexWrap:'wrap'}}>
          {step>1 && <button type="button" className="secondary" disabled={busy} onClick={()=>move(step-1)}>{tr?'Geri':'Back'}</button>}
          <button key={step} type="submit" className="primary" disabled={busy || !name.trim()}>
            {busy ? t('Saving…') : step<3 ? (tr?'Devam':'Continue') : sample ? (tr?'Örneği bitir':'Finish sample') : t(editingId?'Update connector':'Save connector')}
          </button>
          <button type="button" className="secondary" disabled={busy} onClick={()=>{reset();setNotice('')}}>{t('Cancel')}</button>
        </div>
      </form>}

      <p role="status">{notice}</p>
      <section className="panel data-panel">
        <h2>{tr?'Veri akışı':'Data flow'}</h2>
        {state==='failed' && <p role="alert">{tr?'Güncelleme başarısız. Önceki veriler eski olabilir.':'Refresh failed. Previous data may be stale.'}</p>}
        {state==='loading' && <p role="status">{t('Loading…')}</p>}
        {items.length>0 && <p>{tr?'Son 100 kaynak ve 100 aktarım içindeki en yeni eşleşme gösterilir. Kayıp sayısı ölçülmüyor.':'Latest matching import among 100 sources and 100 recent jobs. Loss is not measured.'}</p>}
        <div className="panel-head"><div><h2>{t('Configured cloud sources')}</h2><p>{t('Health updates after scheduled polling, every five minutes.')}</p></div><button className="icon-button" aria-label={t('Refresh')} onClick={() => void load()}><RefreshCw size={16} /></button></div>
        {items.length ? <div className="table-wrap" role="region" aria-label={t('Configured cloud sources')} tabIndex={0} style={{overflowX:'auto'}}><table><thead><tr><th>{t('SOURCE')}</th><th>{t('STATUS')}</th><th>{t('LAST SUCCESS')}</th><th>{tr?'SON AKTARIM':'LATEST IMPORT'}</th><th>{t('DETAILS')}</th>{canManage && <th>{t('ACTIONS')}</th>}</tr></thead><tbody>
          {items.map(item => <tr key={item.id}>
            <td><b>{item.name}</b><small>{item.provider === 'aws_cloudtrail' ? 'AWS CloudTrail' : item.provider === 'azure_activity' ? 'Azure Activity Log' : item.provider === 'gcp_audit' ? 'Google Cloud Audit Logs' : item.provider === 'entra_signin' ? 'Microsoft Entra sign-ins' : t('Unknown provider')}</small><small>{Object.entries(item.config || {}).map(([key, value]) => `${key}: ${value}`).join(' · ')}</small></td>
            <td><span className={`status ${statusClass(item.status)}`}>{!item.enabled && item.status!=='revoked' ? t('Paused') : t(item.status)}</span></td>
            <td>{date(item.last_success_at)}</td>
            <td>{jobs ? <JobSummary language={language} job={jobs.get(item.data_source_id)?.adapter === item.provider ? jobs.get(item.data_source_id) : undefined}/> : (tr?'Sayaçlar kullanılamıyor':'Counts unavailable')}</td>
            <td>{item.last_error ? t(item.last_error) : item.last_success_at ? t('Last successful poll recorded.') : t('No successful poll yet.')}</td>
            {canManage && <td>{item.status === 'revoked' ? t('Revoked') : <div className="sensor-registry-actions"><button className="secondary" disabled={busy || !item.enabled || ['queued', 'polling'].includes(item.status)} onClick={() => void poll(item.id)}>{t('Poll now')}</button><button className="secondary" disabled={busy} onClick={() => void toggle(item)}>{item.enabled ? t('Pause') : t('Enable')}</button><button className="secondary" disabled={busy || ['queued', 'polling'].includes(item.status)} onClick={() => edit(item)}>{t('Rotate credentials')}</button><button className="secondary" disabled={busy} onClick={() => void revoke(item)}>{t('Revoke')}</button></div>}</td>}
          </tr>)}
        </tbody></table></div> : state==='ok' && <p>{t('No cloud connectors configured yet.')}</p>}
      </section>
    </div>
  )
}
