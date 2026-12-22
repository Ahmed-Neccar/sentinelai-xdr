import { useEffect, useRef, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { X } from 'lucide-react'

const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])'

function isAvailable(control: HTMLElement) {
  if (control.tabIndex < 0 || control.matches(':disabled,input[type="hidden"]') || control.closest('[hidden],[inert]')) return false
  if (getComputedStyle(control).visibility !== 'visible') return false
  for (let node: HTMLElement | null = control; node; node = node.parentElement) {
    if (getComputedStyle(node).display === 'none') return false
  }
  return true
}

/** A centred dialog with a focus trap, Escape to close and focus returned to what opened it. */
export default function Modal({ title, closeLabel, onClose, children, busy = false }: { title: string; closeLabel: string; onClose: () => void; children: ReactNode; busy?: boolean }) {
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const opener = document.activeElement
    return () => {
      if (opener instanceof HTMLElement) opener.focus()
    }
  }, [])

  useEffect(() => {
    const element = box.current
    if (!element) return
    const controls = [...element.querySelectorAll<HTMLElement>(FOCUSABLE)]
    const first = controls.find(control => control.matches('input,select,textarea') && isAvailable(control))
      ?? controls.find(isAvailable)
    const target = first ?? element
    target.focus()
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !busy) { onClose(); return }
      if (event.key !== 'Tab') return
      const items = [...element.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(isAvailable)
      if (!items.length) {
        event.preventDefault()
        element.focus()
        return
      }
      const first = items[0]
      const last = items[items.length - 1]
      const active = document.activeElement
      const boundary = event.shiftKey ? first : last
      if (!element.contains(active) || active === boundary) {
        event.preventDefault()
        const destination = event.shiftKey ? last : first
        destination.focus()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [busy])
  // Rendered on the body: a parent with a blur filter would otherwise become the containing block of this fixed layer.
  return createPortal(
    <div className="modal-backdrop" onMouseDown={event => { if (event.target === event.currentTarget && !busy) onClose() }}>
      <div className="modal" role="dialog" tabIndex={-1} aria-modal="true" aria-label={title} ref={box}>
        <header className="modal-head">
          <h2>{title}</h2>
          <button type="button" className="icon-button" aria-label={closeLabel} onClick={onClose} disabled={busy}><X size={18} /></button>
        </header>
        <div className="modal-body">{children}</div>
      </div>
    </div>
    , document.body)
}
