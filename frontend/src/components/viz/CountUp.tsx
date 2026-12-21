import { useEffect, useRef, useState } from 'react'
import { prefersReducedMotion } from '../../design/motion'

/** A number that counts up to its value once, then follows changes. */
export default function CountUp({ value, locale = 'en-US', duration = 900 }: { value: number; locale?: string; duration?: number }) {
  const [shown, setShown] = useState(prefersReducedMotion() ? value : 0)
  const from = useRef(0)
  useEffect(() => {
    const motion = window.matchMedia?.('(prefers-reduced-motion: reduce)')
    const finish = () => {
      from.current = value
      setShown(value)
    }
    if (motion?.matches || duration <= 0) {
      finish()
      return
    }
    const start = performance.now()
    const origin = from.current
    let frame = 0
    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration)
      const eased = 1 - Math.pow(1 - progress, 3)
      const current = Math.round(origin + (value - origin) * eased)
      setShown(current)
      from.current = current
      if (progress < 1) frame = requestAnimationFrame(tick)
    }
    frame = requestAnimationFrame(tick)
    const onChange = (event: MediaQueryListEvent) => {
      if (!event.matches) return
      cancelAnimationFrame(frame)
      finish()
    }
    motion?.addEventListener?.('change', onChange)
    return () => {
      motion?.removeEventListener?.('change', onChange)
      cancelAnimationFrame(frame)
    }
  }, [value, duration])
  return (
    <span className="count-up">
      <span aria-hidden="true">{shown.toLocaleString(locale)}</span>
      <span style={{ position: 'absolute', width: 1, height: 1, overflow: 'hidden', clipPath: 'inset(50%)' }}>
        {value.toLocaleString(locale)}
      </span>
    </span>
  )
}
