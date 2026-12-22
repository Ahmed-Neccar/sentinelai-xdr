import { AlertTriangle, X } from 'lucide-react'
import { useLayoutEffect, useRef, useState } from 'react'

export function ErrorToast({ message, closeLabel, dismiss }: {
  message: string
  closeLabel: string
  dismiss: () => void
}) {
  const text = useRef<HTMLSpanElement>(null)
  const [scrollable, setScrollable] = useState(false)
  useLayoutEffect(() => {
    const node = text.current!
    node.scrollTop = 0
    const measure = () => setScrollable(node.scrollHeight > node.clientHeight)
    measure()
    if (typeof ResizeObserver === 'undefined') {
      window.addEventListener('resize', measure)
      return () => window.removeEventListener('resize', measure)
    }
    const observer = new ResizeObserver(measure)
    observer.observe(node)
    return () => observer.disconnect()
  }, [message])
  return <div role="alert" className="toast">
    <AlertTriangle size={16} aria-hidden />
    <span ref={text} tabIndex={scrollable ? 0 : undefined}>{message}</span>
    <button type="button" aria-label={closeLabel} onClick={dismiss}><X size={15}/></button>
  </div>
}
