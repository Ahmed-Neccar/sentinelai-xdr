import { useState, type ReactNode } from 'react'
import type { Language } from '../../i18n'

export const PAGE_SIZE = 25

export function PagedRows<T>({items,language,children,manualRefresh}:{
  items:T[];language:Language;children:(rows:T[])=>ReactNode
  manualRefresh?:'pending'|'idle'
}) {
  const [index,setIndex]=useState(0)
  const last=Math.max(0,Math.ceil(items.length/PAGE_SIZE)-1)
  const page=Math.min(index,last)
  // Opted-in lists keep their position without rendering stale rows or controls.
  if(manualRefresh==='pending')return null
  // Remember the smaller page so later growth cannot revive an out-of-range index.
  if(manualRefresh==='idle'&&index>last)setIndex(last)
  const start=page*PAGE_SIZE
  const tr=language==='tr'
  return <>
    {items.length>PAGE_SIZE && <nav aria-label={tr?'Yüklenen satırlar':'Loaded rows'}
      style={{display:'flex',flexWrap:'wrap',alignItems:'center',gap:12,padding:12}}>
      <button type="button" className="secondary" disabled={page===0} onClick={()=>setIndex(page-1)}>{tr?'Önceki':'Previous'}</button>
      <span role="status">{tr?'Yüklenen':'Loaded'} · {start+1}–{Math.min(start+PAGE_SIZE,items.length)} / {items.length}</span>
      <button type="button" className="secondary" disabled={page===last} onClick={()=>setIndex(page+1)}>{tr?'Sonraki':'Next'}</button>
    </nav>}
    {children(items.slice(start,start+PAGE_SIZE))}
  </>
}
