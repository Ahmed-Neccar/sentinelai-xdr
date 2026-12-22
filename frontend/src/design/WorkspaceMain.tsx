import { useLayoutEffect, useRef, type ReactNode } from 'react'

export function WorkspaceMain({ section, label, children }: {
  section: string
  label: string
  children: ReactNode
}) {
  const main = useRef<HTMLElement>(null)
  useLayoutEffect(() => {
    const previous = document.title
    document.title = label + ' · SentinelAI XDR'
    return () => { document.title = previous }
  }, [label])
  useLayoutEffect(() => {
    const preference = window.matchMedia?.('(prefers-reduced-motion: reduce)')
    if (preference?.matches) return
    // Keep inputs, scroll positions and fixed overlays in their existing DOM tree.
    const panels = main.current?.querySelectorAll<HTMLElement>(':scope > .content')
    if (!panels?.length) return
    const transitions = Array.from(panels, panel => panel.animate?.(
      [{ opacity: .72 }, { opacity: 1 }],
      { duration: 180, easing: 'ease-out' }
    ))
    function stop() {
      transitions.splice(0).forEach(animation => animation?.cancel())
      preference?.removeEventListener?.('change', stop)
    }
    preference?.addEventListener?.('change', stop)
    return stop
  }, [section])
  return <main ref={main} aria-label={label} id="content" tabIndex={-1} className="main">{children}</main>
}
