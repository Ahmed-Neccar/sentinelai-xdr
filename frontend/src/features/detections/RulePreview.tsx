import { useEffect, useState } from 'react'
import Drawer from '../../components/ui/Drawer'
import { api } from '../../services/http'
import { translate, type Language } from '../../i18n'

type Version = { version:number; severity:string; spec:Record<string,unknown> }
export type Rule = { id:string; rule_id:string; title:string; description:string; current_version:number; enabled:boolean; versions:Version[] }

export function RulePreview({ rule, language, canManage, close, refresh }: {
  rule: Rule; language:Language; canManage:boolean; close:()=>void; refresh:()=>void
}) {
  const tr = language==='tr'
  const [total,setTotal] = useState<number|null>(null)
  const [busy,setBusy] = useState(false)
  const [failed,setFailed] = useState(false)
  const [confirmed,setConfirmed] = useState(false)
  const versions = [...(rule.versions??[])].sort((a,b)=>b.version-a.version)
  const current = versions.find(v=>v.version===rule.current_version)
  const others = versions.filter(v=>v!==current)
  const [compare,setCompare] = useState(others[0]?.version)
  const prior = others.find(v=>v.version===compare)
  useEffect(()=>{
    let live=true
    api<{total:number}>('/detections?'+new URLSearchParams({rule_id:rule.rule_id,page_size:'1'}))
      .then(d=>{if(live)setTotal(d.total)}).catch(()=>{if(live)setTotal(-1)})
    return ()=>{live=false}
  },[rule.rule_id])
  async function apply() {
    if (!canManage || !confirmed || busy) return
    setBusy(true)
    setFailed(false)
    try {
      await api('/rules/'+encodeURIComponent(rule.id),{method:'PATCH',body:JSON.stringify({enabled:!rule.enabled})})
      close()
      refresh()
    } catch { setFailed(true); setBusy(false) }
  }
  const [preview,setPreview]=useState<{current:number,target:number,changed_fields:string[]}>()
  async function changeVersion(activate:boolean){
    if(!canManage||busy||!prior)return
    const target=prior.version
    if(activate && (preview?.current!==rule.current_version||preview.target!==target||
      !window.confirm((tr?'Kural sürümünü değiştir? ':'Change rule version? ')+rule.rule_id+' · v'+rule.current_version+' → v'+target)))return
    setBusy(true)
    setFailed(false)
    try{
      const result=await api<{current:number,target:number,changed_fields:string[]}>(
        '/rules/'+encodeURIComponent(rule.id)+(activate?'/activate':'/preview'),
        {method:'POST',body:JSON.stringify({expected_current:rule.current_version,target})})
      if(result.current!==rule.current_version||result.target!==target||!Array.isArray(result.changed_fields))throw Error()
      if(activate){close();refresh()}
      else setPreview(result)
    }catch{setFailed(true);setPreview(undefined)}
    finally{setBusy(false)}
  }
  const keys = new Set([...Object.keys(current?.spec??{}),...Object.keys(prior?.spec??{})])
  const value = (v: Version|undefined,k:string) => JSON.stringify(v?.spec?.[k]) ?? '—'
  const changes = [...keys].filter(k=>!prior||value(current,k)!==value(prior,k))
  return <Drawer title={rule.title} eyebrow={tr?'KURAL ÖNİZLEMESİ':'RULE PREVIEW'} closeLabel={translate('Close',language)} onClose={close}>
    <section style={{padding:16,overflowWrap:'anywhere'}}>
      {canManage&&current&&<VersionDraft rule={rule} tr={tr} refresh={refresh} locked={busy}/>}
      <p>{rule.rule_id} · v{rule.current_version} · {rule.enabled?(tr?'Etkin':'Enabled'):(tr?'Devre dışı':'Disabled')}</p>
      <p>{rule.description}</p>
      <h3>{tr?'Değişiklik etkisi':'Change impact'}</h3>
      <p>{rule.enabled ? (tr?'Devre dışı bırakılırsa yeni olaylar bu kuralla değerlendirilmez.':'Disabling stops evaluation of new events by this rule.') :
        (tr?'Etkinleştirilirse yeni olaylar bu kuralla değerlendirilir.':'Enabling evaluates new events against this rule.')}</p>
      <p role="status">{tr?'Tüm sürümlerde geçmiş bulgu sayısı':'Historical findings across versions'} · {total===null?'…':total<0?(tr?'Alınamadı':'Unavailable'):total}</p>
      <p>{tr?'Geçmiş sayı gelecekteki eşleşmeleri tahmin etmez.':'Past counts do not predict future matches.'}</p>
      {current && <details>
        <summary>{tr?'Sürüm ve ayarları karşılaştır':'Compare versions and settings'}</summary>
        {prior && <label>{tr?'Karşılaştırılan sürüm':'Compare with'}
          <select disabled={busy} value={compare} onChange={e=>{setPreview(undefined);setCompare(Number(e.target.value))}}>{others.map(v=><option key={v.version} value={v.version}>v{v.version}</option>)}</select>
        </label>}
        <p>{tr?'Önem':'Severity'} · {prior && prior.severity+' → '}{current.severity}</p>
        {changes.map(k=><p key={k}><b>{k}</b> · {prior && value(prior,k)+' → '}{value(current,k)}</p>)}
        {canManage && prior && <>
          <button type="button" className="secondary" disabled={busy} onClick={()=>void changeVersion(false)}>{tr?'Sunucuda karşılaştır':'Compare on server'}</button>
          {preview && <div>
            <p role="status">v{preview.current} → v{preview.target} · {preview.changed_fields.join(', ')||'—'}</p>
            <button type="button" disabled={busy} className="secondary" onClick={()=>void changeVersion(true)}>{tr?'Bu sürümü etkinleştir':'Activate this version'} v{preview.target}</button>
          </div>}
        </>}
        {!prior && <p>{tr?'Başka sürüm yok.':'No other version available.'}</p>}
      </details>}
      {canManage && <>
        <p><label><input type="checkbox" checked={confirmed} disabled={busy} onChange={e=>setConfirmed(e.target.checked)}/>
          {tr?'Durum değişikliğini onaylıyorum':'Confirm state change'}</label></p>
        <button type="button" className="primary" disabled={!confirmed||busy} onClick={apply}>
          {rule.enabled?(tr?'Devre dışı bırak':'Disable'):(tr?'Etkinleştir':'Enable')}
        </button>
        {failed && <p role="alert">{tr?'Güncellenemedi.':'Update failed.'}</p>}
      </>}
    </section>
  </Drawer>
}

export function VersionDraft({rule,tr,refresh,locked}:{rule:Rule,tr:boolean,refresh:()=>void,locked:boolean}){
  const [busy,setBusy]=useState(false)
  const [notice,setNotice]=useState('')
  async function create(form:HTMLFormElement){
    const fields=new FormData(form)
    const body:Record<string,number|string>={expected_current:rule.current_version}
    for(const key of ['threshold','window_seconds','severity']){
      const value=fields.get(key)
      if(value)body[key]=key==='severity'?String(value):Number(value)
    }
    if(Object.keys(body).length===1){
      setNotice(tr?'En az bir alan girin.':'Enter at least one field.')
      return
    }
    if(locked||busy||!form.checkValidity()||!window.confirm((tr?'Etkinleştirmeden kaydet? ':'Save without activating? ')+rule.rule_id))return
    setBusy(true)
    setNotice('')
    try{
      const saved=await api<Version&{current_version:number}>('/rules/'+encodeURIComponent(rule.id)+'/versions',{method:'POST',body:JSON.stringify(body)})
      if(saved.current_version!==rule.current_version||!Number.isInteger(saved.version)||saved.version<=rule.current_version||
        !saved.spec||!saved.severity||rule.versions.some(v=>v.version===saved.version))throw Error()
      setNotice('v'+saved.version+(tr?' kaydedildi. Önizleme için yeniden açın.':' saved. Reopen to preview.'))
      form.reset()
      refresh()
    }catch{setNotice(tr?'Sürüm doğrulanamadı. Kuralı yeniden açın.':'Version unverified. Reopen the rule.')}
    finally{setBusy(false)}
  }
  return <details><summary>{tr?'Yeni sürüm':'New version'}</summary>
    <form onChange={()=>setNotice('')} onSubmit={e=>{e.preventDefault();void create(e.currentTarget)}}>
      <fieldset disabled={locked||busy}>
        <label>{tr?'Eşik':'Threshold'}<input type="number" name="threshold" min={1} max={100000}/></label>
        <label>{tr?'Pencere (sn)':'Window (s)'}<input type="number" name="window_seconds" min={1} max={86400}/></label>
        <label>{tr?'Önem':'Severity'}<select name="severity"><option value="">—</option>
          {['informational','low','medium','high','critical'].map(v=><option key={v} value={v}>{translate(v,tr?'tr':'en')}</option>)}</select></label>
        <button>{tr?'Sürümü kaydet':'Save version'}</button>
      </fieldset>
      <p role="status">{notice}</p>
    </form>
  </details>
}
