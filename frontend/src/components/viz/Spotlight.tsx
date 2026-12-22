import { useEffect, useRef, type HTMLAttributes, type ReactNode } from 'react'

/** A card with a soft light that follows the pointer. Pure CSS variables, no re-render per move. */
export default function Spotlight({ children, className = '', ...rest }: { children: ReactNode } & HTMLAttributes<HTMLDivElement>) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const card = ref.current
    if (!card) return
    const motion = window.matchMedia?.('(prefers-reduced-motion: reduce)')
    let frame: number | undefined
    let x = 0, y = 0
    const reset = () => {
      if (frame !== undefined) cancelAnimationFrame(frame)
      frame = undefined
      card.style.removeProperty('--mx')
      card.style.removeProperty('--my')
    }
    const move = (event: PointerEvent) => {
      if (event.pointerType === 'touch' || motion?.matches) return
      x = event.clientX
      y = event.clientY
      if (frame !== undefined) return
      frame = requestAnimationFrame(() => {
        frame = undefined
        if (motion?.matches) return
        const box = card.getBoundingClientRect()
        card.style.setProperty('--mx', `${x - box.left}px`)
        card.style.setProperty('--my', `${y - box.top}px`)
      })
    }
    card.addEventListener('pointermove', move)
    card.addEventListener('pointerleave', reset)
    motion?.addEventListener?.('change', reset)
    return () => {
      card.removeEventListener('pointermove', move)
      card.removeEventListener('pointerleave', reset)
      motion?.removeEventListener?.('change', reset)
      reset()
    }
  }, [])
  return <div ref={ref} className={`spotlight ${className}`} {...rest}>{children}</div>
}
