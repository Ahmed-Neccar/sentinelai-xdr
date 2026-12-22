import { useEffect, type RefObject } from 'react'
import Lenis from 'lenis'


/**
 * Smooth scrolling for one long reading container only (a threat summary or case report).
 *
 * It is deliberately never attached to `window`: the side menu, the event feed and the slide-over
 * drawers each scroll on their own, and a global smooth scroller would fight them. The instance
 * is destroyed with the container.
 */
export function useScopedLenis(wrapper: RefObject<HTMLElement | null>, content: RefObject<HTMLElement | null>) {
  useEffect(() => {
    const outer = wrapper.current
    const inner = content.current
    if (!outer || !inner) return
    const preference = window.matchMedia?.('(prefers-reduced-motion: reduce)')
    let instance: Lenis | undefined
    function sync() {
      instance?.destroy()
      instance = preference?.matches ? undefined : new Lenis({
        wrapper: outer!, content: inner!, lerp: 0.12, smoothWheel: true, autoRaf: true
      })
    }
    sync()
    preference?.addEventListener?.('change', sync)
    return () => {
      preference?.removeEventListener?.('change', sync)
      instance?.destroy()
    }
  }, [wrapper, content])
}
