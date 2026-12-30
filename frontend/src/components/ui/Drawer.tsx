import { useEffect, useId, useRef, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { X } from 'lucide-react'

const FOCUSABLE = 'a[href],button,input,select,textarea,details > summary:first-of-type,[tabindex]'

function tabStops(element: HTMLElement) {
  return [...element.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(control => {
    if (control.tabIndex < 0 || control.matches(':disabled,input[type="hidden"]') || control.closest('[hidden],[inert]')) return false
    if (getComputedStyle(control).visibility !== 'visible') return false
    for (let node: HTMLElement | null = control; node; node = node.parentElement) {
      if (getComputedStyle(node).display === 'none') return false
      // A closed details exposes only its first summary to sequential focus.
      if (node.matches('details:not([open])')) {
        const summary = [...node.children].find(child => child.tagName === 'SUMMARY')
        if (!summary?.contains(control)) return false
      }
    }
    return true
  })
}

/**
 * A panel that slides in from the right over the page. It scrolls on its own, traps the keyboard
 * focus while open, closes on Escape or a click outside, and hands focus back when it closes.
 */
export default function Drawer({
  title,
  eyebrow,
  closeLabel,
  onClose,
  children,
  width = 640,
}: {
  title: ReactNode
  eyebrow?: string
  closeLabel: string
  onClose: () => void
  children: ReactNode
  width?: number
}) {
  const titleId = useId()
  const panel = useRef<HTMLDivElement>(null)
  const close = useRef(onClose)
  useEffect(() => { close.current = onClose }, [onClose])
  const returnTo = useRef<Element | null>(null)

  useEffect(() => {
    returnTo.current = document.activeElement
    const element = panel.current
    if (!element) return
    tabStops(element)[0]?.focus()
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { close.current(); return }
      if (event.key !== 'Tab') return
      const items = tabStops(element)
      if (!items.length) return
      const first = items[0]
      const last = items[items.length - 1]
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus() }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus() }
    }
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('keydown', onKey)
      if (returnTo.current instanceof HTMLElement) returnTo.current.focus()
    }
  }, [])

  // Rendered on the body: a parent with a blur filter would otherwise become the containing block of this fixed layer.
  return createPortal(
    <div className="drawer-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) onClose() }}>
      <div className="drawer" role="dialog" aria-modal="true" aria-labelledby={titleId} ref={panel} style={{ width: `min(${width}px, 100vw)` }}>
        <header className="drawer-head">
          <div>
            {eyebrow && <div className="eyebrow">{eyebrow}</div>}
            <h2 id={titleId}>{title}</h2>
          </div>
          <button type="button" className="icon-button" aria-label={closeLabel} onClick={onClose}><X size={18} /></button>
        </header>
        <div className="drawer-body">{children}</div>
      </div>
    </div>
    , document.body)
}
