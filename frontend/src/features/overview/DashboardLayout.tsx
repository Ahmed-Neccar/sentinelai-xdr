import { Children, Fragment, useRef, useState, type ReactNode } from 'react'
import './dashboardLayout.css'

const names = [
  ['Risk','Risk'], ['Metrics','Ölçümler'], ['Findings','Bulgular'],
  ['Sensors','Sensörler'], ['Responses','Müdahaleler'],
  ['Ingestion','Veri alımı'], ['Health','Sistem sağlığı'],
]
const defaults = names.map((_,id) => ({id, wide:false}))
type Layout = typeof defaults

function restore(key:string): Layout {
  try {
    const data = JSON.parse(localStorage.getItem(key) || 'null')
    if (Array.isArray(data) && data.length === names.length &&
        data.every(row => Number.isInteger(row?.id) && row.id >= 0 && row.id < names.length && typeof row.wide === 'boolean') &&
        new Set(data.map(row => row.id)).size === names.length) return data
  } catch { /* Private browsing or damaged preferences. */ }
  return defaults
}

export default function DashboardLayout({ storageKey, language, children }: {
  storageKey: string; language: string; children: ReactNode
}) {
  const [layout,setLayout] = useState(() => restore(storageKey))
  const [feedback,setFeedback] = useState('')
  const dragging = useRef<number | null>(null)
  const widgets = Children.toArray(children)
  const tr = language === 'tr'
  const label = (id:number) => names[id][tr ? 1 : 0]
  const save = (next:Layout, message:string) => {
    setLayout(next)
    try {
      localStorage.setItem(storageKey, JSON.stringify(next))
      setFeedback(message)
    } catch {
      setFeedback(tr ? 'Düzen yalnız bu oturumda geçerli.' : 'Layout could not be saved in this browser.')
    }
  }
  function move(from:number, to:number) {
    if (from === to || to < 0 || to >= layout.length) return
    const next = [...layout]
    const [item] = next.splice(from,1)
    next.splice(to,0,item)
    save(next, label(item.id) + ' · ' + (to + 1) + ' / ' + layout.length)
  }
  return <>
    <details className="layout-editor">
      <summary>{tr ? 'Panel düzenini değiştir' : 'Edit dashboard layout'}</summary>
      <p>{tr ? 'Sürükleyin veya yukarı ve aşağı düğmelerini kullanın. Dar ekranda tüm kartlar tam genişliktedir.' : 'Drag or use the up and down buttons. On narrow screens all cards use the full width.'}</p>
      <ol>{layout.map(({id,wide},i) => <li key={id} draggable
        onDragStart={e => { dragging.current = i; e.dataTransfer.setData('text/plain', label(id)) }}
        onDragEnd={() => { dragging.current = null }}
        onDragOver={e => { if (dragging.current !== null) e.preventDefault() }}
        onDrop={e => {
          e.preventDefault()
          if (dragging.current !== null) move(dragging.current,i)
          dragging.current = null
        }}>
        <span>{i+1}. {label(id)}</span>
        <button type="button" className="secondary" aria-label={label(id)+(tr?' yukarı':' up')} aria-disabled={i===0} onClick={()=>move(i,i-1)}>↑</button>
        <button type="button" className="secondary" aria-label={label(id)+(tr?' aşağı':' down')} aria-disabled={i===layout.length-1} onClick={()=>move(i,i+1)}>↓</button>
        {id < 5 && <label><input type="checkbox" checked={wide} aria-label={label(id)+(tr?' tam genişlik':' full width')}
          onChange={()=>save(layout.map(row=>row.id===id ? {...row,wide:!wide} : row),tr?'Boyut kaydedildi.':'Size saved.')}/>
          {tr?'Tam genişlik':'Full width'}</label>}
      </li>)}</ol>
      <button type="button" className="secondary" onClick={()=>save(defaults,tr?'Varsayılan düzen geri yüklendi.':'Default layout restored.')}>{tr?'Varsayılana dön':'Reset layout'}</button>
      {feedback && <p role="status">{feedback}</p>}
    </details>
    <div className="bento" data-wide={layout.filter(row=>row.wide).map(row=>row.id).join(' ')}>
      {layout.map(({id})=><Fragment key={id}>{widgets[id]}</Fragment>)}
    </div>
  </>
}
