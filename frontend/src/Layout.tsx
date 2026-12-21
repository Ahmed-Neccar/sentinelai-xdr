import {Children, useState, type ReactNode} from 'react'

const initial = {order:[0,1,2,3,4,5,6], wide:[] as number[]}
function read(key:string) {
  try {
    const value = JSON.parse(localStorage.getItem(key) || 'null')
    if (Array.isArray(value?.order) && value.order.length===7 &&
        initial.order.every(i=>value.order.includes(i)) && Array.isArray(value.wide))
      return value as typeof initial
  } catch {}
  return initial
}

export function Layout({children,storage,tr}:{children:ReactNode,storage:string,tr:boolean}) {
  const cards = Children.toArray(children)
  const names = tr ? ['Risk','Ölçümler','Bulgular','Sensörler','Eylemler','İşleme','Sistem'] :
    ['Risk','Metrics','Findings','Sensors','Actions','Ingestion','System']
  const [layout,setLayout] = useState(()=>read(storage))
  const [message,setMessage] = useState('')
  const {order,wide}=layout
  function save(next:typeof initial, status:string){
    setLayout(next)
    try { localStorage.setItem(storage,JSON.stringify(next)); setMessage(status) }
    catch { setMessage(tr?'Düzen kaydedilemedi':'Layout could not be saved') }
  }
  function move(from:number,to:number){
    if(!Number.isInteger(from)||from<0||from>=order.length||to<0||to>=order.length)return
    const copy=order.slice()
    copy.splice(to,0,...copy.splice(from,1))
    save({order:copy,wide}, names[order[from]]+' · '+(to+1)+' / '+order.length)
  }
  return <>
    <details className="panel" style={{padding:12}}>
      <summary style={{cursor:'pointer'}}>{tr?'Paneli düzenle':'Edit dashboard'}</summary>
      {order.map((id,index)=><div key={id} draggable
        style={{display:'flex',alignItems:'center',gap:6,flexWrap:'wrap',marginBlock:6,cursor:'grab'}}
        onDragStart={e=>e.dataTransfer.setData('application/x-bento',String(index))}
        onDragOver={e=>e.preventDefault()} onDrop={e=>{
          e.preventDefault()
          const source=e.dataTransfer.getData('application/x-bento')
          if(source)move(Number(source),index)
        }}>
        <span style={{flex:1}}>{index+1}. {names[id]}</span>
        {[-1,1].map(delta=><button className="secondary" key={delta}
          aria-label={names[id]+' '+(delta<0?(tr?'yukarı':'up'):(tr?'aşağı':'down'))}
          aria-disabled={index+delta<0||index+delta>=order.length}
          onKeyDown={e=>{if(e.key==="ArrowUp"||e.key==="ArrowDown"){e.preventDefault();move(index,index+(e.key==="ArrowUp"?-1:1))}}} onClick={()=>move(index,index+delta)}>{delta<0?'↑':'↓'}</button>)}
        <button className="secondary" aria-pressed={wide.includes(id)}
          aria-label={names[id]+' '+(tr?'boyut':'size')}
          onClick={()=>save({order,wide:wide.includes(id)?wide.filter(x=>x!==id):[...wide,id]},names[id])}>
          {wide.includes(id)?(tr?'Tam':'Full'):'Normal'}
        </button>
      </div>)}
      <button className="secondary" onClick={()=>save(initial,tr?'Sıfırlandı':'Reset')}>{tr?'Varsayılana dön':'Restore defaults'}</button>
      <span aria-live="polite">{message}</span>
    </details>
    <div className="bento">{order.map(id=><div key={id}
      style={wide.includes(id)?{gridColumn:'1 / -1',display:'grid',gridTemplateColumns:'repeat(12,minmax(0,1fr))'}:{display:'contents'}}
      className={wide.includes(id)?'expanded-widget':undefined}>{cards[id]}</div>)}</div>
  </>
}
