import {useState} from 'react'
import {api} from '../../services/http'
import {localDate} from '../../format'
import type {View} from './EventViews'

type Saved={shared?:boolean,owned?:boolean,id:string,name:string,criteria:{range:string,host?:string,query?:string,type?:string,severity?:string}}
type Page={items:Saved[],total:number,page:number,size:number}
type Result={total:number,as_of:string,items:{id:string,event_time:string,host_id?:string,event_type:string,severity:string}[]}
export function ServerSearches({view,tr}:{view:View,tr:boolean}){
  const [shared,setShared]=useState(false)
  const [page,setPage]=useState<Page>()
  const [result,setResult]=useState<{name:string,data:Result}>()
  const [busy,setBusy]=useState(false)
  const [message,setMessage]=useState('')
  const [name,setName]=useState('')
  const t=(en:string,tu:string)=>tr?tu:en
  async function perform(action:()=>Promise<void>){
    if(busy)return
    setBusy(true)
    setMessage('')
    setResult(undefined)
    try{await action()}
    catch{setMessage(t('Request failed. Refresh the list to check the current state.','İstek başarısız. Güncel durumu görmek için listeyi yenileyin.'))}
    finally{setBusy(false)}
  }
  async function list(number=1){
    setPage(undefined)
    setPage(await api<Page>('/saved-searches?page='+number+'&size=10'))
  }
  async function save(){
    if(!name.trim()||view.source)return
    const {host,type,severity,query,range}=view
    const criteria={range,host:host||null,type:type||null,severity:severity||null,query:query.trim()||null}
    if(shared&&!window.confirm(t('Share filters with your organization?','Filtreler kuruluşunuzla paylaşılsın mı?')))return
    await api('/saved-searches',{method:'POST',body:JSON.stringify({name:name.trim(),criteria,...(shared?{shared:true}:{})})})
    setShared(false)
    setName('')
    await list()
    setMessage(shared?t('Shared search saved.','Paylaşılan arama kaydedildi.'):t('Private search saved.','Özel arama kaydedildi.'))
  }
  return <details style={{overflowWrap:'anywhere'}}>
    <summary>{t('My server searches','Sunucudaki aramalarım')}</summary>
    <p>{t('Private by default. Searches use device, type, severity, text and time range. Columns stay in this browser.',
      'Varsayılan olarak özeldir. Arama cihaz, tür, önem, metin ve zaman aralığını kullanır. Sütunlar bu tarayıcıda kalır.')}</p>
    {view.source&&<p>{t('Clear the local source filter before saving.','Kaydetmeden önce yerel kaynak filtresini temizleyin.')}</p>}
    <div className="ev-actions">
      <form onSubmit={e=>{e.preventDefault();void perform(save)}}>
        <label><input type="checkbox" checked={shared} disabled={busy} onChange={e=>setShared(e.target.checked)}/>{t('Share with organization','Kuruluşla paylaş')}</label>
        <input required maxLength={100} value={name} disabled={busy} aria-label={t('Search name','Arama adı')}
          placeholder={t('Search name','Arama adı')} onChange={e=>setName(e.target.value)}/>
        <button className="secondary" disabled={busy||!name.trim()||!!view.source}>{t('Save filters on server','Filtreleri sunucuya kaydet')}</button>
      </form>
      <button className="secondary" disabled={busy} onClick={()=>void perform(()=>list())}>{t('Refresh searches','Aramaları yenile')}</button>
    </div>
    <div role="status">{busy?t('Loading…','Yükleniyor…'):message}</div>
    {page && <>
      {!page.total&&<p>{t('No searches.','Arama yok.')}</p>}
      {page.items.map(item=><div key={item.id} className="ev-actions">
        <b>{item.name}</b> {item.shared&&t('Shared','Paylaşıldı')} · {item.criteria.range}
        <button disabled={busy} className="secondary" onClick={()=>void perform(async()=>{
          const data=await api<Result>('/saved-searches/'+encodeURIComponent(item.id)+'/run',{method:'POST'})
          setResult({name:item.name,data})
        })}>{t('Run','Çalıştır')} · {item.name}</button>
        {item.owned===true&&<button disabled={busy} className="secondary" onClick={()=>{
          if(window.confirm(t('Delete search? ','Arama silinsin mi? ')+item.name))void perform(async()=>{
            await api('/saved-searches/'+encodeURIComponent(item.id),{method:'DELETE'})
            await list(page.items.length===1?Math.max(1,page.page-1):page.page)
          })
        }}>{t('Delete','Sil')} · {item.name}</button>}
      </div>)}
      {page.total>page.size&&<div className="ev-actions">
        <button disabled={busy||page.page===1} onClick={()=>void perform(()=>list(page.page-1))}>{t('Previous','Önceki')}</button>
        {page.page} / {Math.ceil(page.total/page.size)}
        <button disabled={busy||page.page*page.size>=page.total} onClick={()=>void perform(()=>list(page.page+1))}>{t('Next','Sonraki')}</button>
      </div>}
    </>}
    {result&&<>
      <p role="status">{result.name} · {localDate(result.data.as_of,tr?'tr':'en')} · {result.data.items.length} / {result.data.total}</p>
      {result.data.items.map(row=><p key={row.id}>{localDate(row.event_time,tr?'tr':'en')} · {row.host_id||'—'} · {row.event_type} · {row.severity} · {row.id}</p>)}
    </>}
  </details>
}
