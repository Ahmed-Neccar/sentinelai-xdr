import { useLayoutEffect, useRef, type ReactNode } from 'react'

export function WorkspaceNav({ section, label, children }: {
  section: string
  label: string
  children: ReactNode
}) {
  const ref = useRef<HTMLElement>(null)
  useLayoutEffect(() => {
    const nav = ref.current
    const current = nav?.querySelector<HTMLElement>('[aria-current="page"]')
    if (!nav) return
    function reveal() {
      if (!nav || nav.scrollWidth <= nav.clientWidth) return
      const focused = document.activeElement
      const target = focused && nav.contains(focused) ? focused : current
      if (!target) return
      const bounds = nav.getBoundingClientRect()
      const item = target.getBoundingClientRect()
      const delta = Math.min(0, item.left - bounds.left) || Math.max(0, item.right - bounds.right)
      if (delta) nav.scrollLeft += delta
    }
    reveal()
    nav.addEventListener('focusin', reveal)
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(reveal)
    observer?.observe(nav)
    // A badge or translated label can shift every following button.
    for (const child of Array.from(nav.children)) observer?.observe(child)
    return () => {
      nav.removeEventListener('focusin', reveal)
      observer?.disconnect()
    }
  }, [section, label])
  return <nav ref={ref} aria-label={label} onKeyDown={event => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || event.defaultPrevented) return
    const buttons = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>(':scope > button:enabled:not([hidden])'))
    const index = buttons.indexOf(event.target as HTMLButtonElement)
    if (index < 0) return
    let next = index
    switch (event.key) {
      case 'Home': next = 0; break
      case 'End': next = buttons.length - 1; break
      case 'ArrowRight': case 'ArrowDown': next++; break
      case 'ArrowLeft': case 'ArrowUp': next--; break
      default: return
    }
    event.preventDefault()
    buttons[(next + buttons.length) % buttons.length].focus()
  }}>{children}</nav>
}
