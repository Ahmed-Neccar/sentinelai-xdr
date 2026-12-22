import { useEffect, useId, useRef, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { X } from 'lucide-react'

const FOCUSABLE = ':is(a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])):not(input[type="hidden"]):not([hidden]):not([hidden] *)'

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
    element.querySelector<HTMLElement>(FOCUSABLE)?.focus()
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { close.current(); return }
      if (event.key !== 'Tab') return
      const items = [...element.querySelectorAll<HTMLElement>(FOCUSABLE)]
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
