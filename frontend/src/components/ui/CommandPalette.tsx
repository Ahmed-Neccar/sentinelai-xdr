import { useEffect, useState } from 'react'
import { Search } from 'lucide-react'
import Modal from './Modal'

export default function CommandPalette<T extends string>({ language, items, select }: {
  language: string
  items: { id: T; name: string }[]
  select: (id: T) => void
}) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const tr = language === 'tr'
  const title = tr ? 'Komut paleti' : 'Command palette'
  const search = tr ? 'Sayfa ara' : 'Find a page'
  function show() {
    setQuery('')
    setOpen(true)
  }
  useEffect(() => {
    const shortcut = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing || e.altKey || e.shiftKey || !(e.ctrlKey || e.metaKey)
        || e.key.toLowerCase() !== 'k' || document.querySelector('[role="dialog"],dialog[open],.backdrop')) return
      e.preventDefault()
      show()
    }
    window.addEventListener('keydown', shortcut)
    return () => window.removeEventListener('keydown', shortcut)
  }, [])
  const lower = (s: string) => s.toLocaleLowerCase(tr ? 'tr' : 'en')
  const matches = items.filter(item => lower(item.name).includes(lower(query.trim())))
  function go(id: T) {
    setOpen(false)
    select(id)
  }
  return <>
    <button type="button" aria-label={title} title={title + ' (Ctrl / ⌘ K)'} aria-keyshortcuts="Control+k Meta+k"
      aria-haspopup="dialog" onClick={show}><Search size={17} aria-hidden="true" /></button>
    {open && <Modal title={title} closeLabel={tr ? 'Kapat' : 'Close'} onClose={() => setOpen(false)}>
      <div style={{ display: 'grid', gap: 8, gridTemplateColumns: 'minmax(0,1fr)' }} onKeyDown={e => {
        if (e.nativeEvent.isComposing || (e.shiftKey && e.target instanceof HTMLInputElement)) return
        if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
        const buttons = Array.from(e.currentTarget.querySelectorAll('button'))
        if (!buttons.length) return
        e.preventDefault()
        const index = buttons.indexOf(document.activeElement as HTMLButtonElement)
        const next = e.key === 'ArrowDown' ? index + 1 : index < 0 ? buttons.length - 1 : index - 1
        buttons[(next + buttons.length) % buttons.length].focus()
      }}>
        <input aria-label={search} placeholder={search} value={query} onChange={e => setQuery(e.target.value)}
          onKeyDown={e => {
            if (e.key === 'Enter' && !e.nativeEvent.isComposing && matches.length) {
              e.preventDefault()
              go(matches[0].id)
            }
          }} />
        <small role="status">{matches.length ? (tr ? 'Sonuç' : 'Results') + ' · ' + matches.length
          : tr ? 'Sonuç bulunamadı' : 'No results'}</small>
        {matches.map(item => <button key={item.id} type="button" className="secondary"
          onClick={() => go(item.id)}>{item.name}</button>)}
      </div>
    </Modal>}
  </>
}
