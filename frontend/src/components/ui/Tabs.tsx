import { useId, type KeyboardEvent, type ReactNode } from 'react'

export type TabItem = { id: string; label: string; content: ReactNode }

/** Arrow keys, Home and End move between tabs. Only the active panel mounts its content. */
export default function Tabs({ items, active, onChange, label }: { items: TabItem[]; active: string; onChange: (id: string) => void; label: string }) {
  const base = useId()
  const index = Math.max(0, items.findIndex(item => item.id === active))
  const move = (event: KeyboardEvent) => {
    if (event.altKey && (event.key === 'ArrowLeft' || event.key === 'ArrowRight')) return
    let next = index
    if (event.key === 'ArrowRight') next = (index + 1) % items.length
    else if (event.key === 'ArrowLeft') next = (index - 1 + items.length) % items.length
    else if (event.key === 'Home') next = 0
    else if (event.key === 'End') next = items.length - 1
    else return
    event.preventDefault()
    const list = event.currentTarget
    const nextId = items[next].id
    onChange(nextId)
    requestAnimationFrame(() => {
      if (!list.contains(list.ownerDocument.activeElement)) return
      list.ownerDocument.getElementById(`${base}-tab-${nextId}`)?.focus()
    })
  }
  return (
    <div className="tabs">
      <div className="tab-list" role="tablist" aria-label={label} onKeyDown={move}>
        {items.map((item, position) => (
          <button
            key={item.id}
            id={`${base}-tab-${item.id}`}
            role="tab"
            type="button"
            aria-selected={position === index}
            aria-controls={`${base}-panel-${item.id}`}
            tabIndex={position === index ? 0 : -1}
            className={position === index ? 'tab active' : 'tab'}
            onClick={() => onChange(item.id)}
          >
            <i aria-hidden="true">{String(position + 1).padStart(2, '0')}</i>{item.label}
          </button>
        ))}
      </div>
      {items.map((item, position) => (
        <div
          key={item.id}
          className="tab-panel"
          role="tabpanel"
          id={`${base}-panel-${item.id}`}
          aria-labelledby={`${base}-tab-${item.id}`}
          tabIndex={position === index ? 0 : -1}
          hidden={position !== index}
        >
          {position === index && item.content}
        </div>
      ))}
    </div>
  )
}
