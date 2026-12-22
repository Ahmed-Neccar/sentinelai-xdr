import { useCallback, useEffect, useRef, useState } from 'react'

type Tone = 'high' | 'critical'
const patterns = {
  high: { notes: [523, 659], step: .25, duration: .21 },
  critical: { notes: [880, 1175, 880], step: .16, duration: .125 },
}

function preference(key: string) {
  try { return localStorage.getItem(key) === 'on' } catch { return false }
}

export function useAlarmSound(scope: string) {
  const key = 'sentinel.alarm.sound.' + scope
  const context = useRef<AudioContext | null>(null)
  const enabled = useRef(false)
  const [on, setOn] = useState(false)
  const [blocked, setBlocked] = useState(false)

  const stop = useCallback(() => {
    const ctx = context.current
    context.current = null
    if (ctx && ctx.state !== 'closed') void ctx.close().catch(() => {})
  }, [])

  // Browsers may require a gesture again after reloading a saved preference.
  const activate = useCallback(() => {
    try {
      const ctx = context.current ?? new AudioContext()
      context.current = ctx
      const sync = () => {
        if (context.current === ctx) setBlocked(ctx.state !== 'running')
      }
      ctx.onstatechange = sync
      sync()
      if (ctx.state !== 'running') void ctx.resume().then(sync, sync)
    } catch { setBlocked(true) }
  }, [])

  useEffect(() => {
    enabled.current = !!scope && preference(key)
    setOn(enabled.current)
    setBlocked(enabled.current)
    function unlock() {
      if (enabled.current && context.current?.state !== 'running') activate()
    }
    window.addEventListener('click', unlock, true)
    window.addEventListener('keydown', unlock, true)
    return () => {
      window.removeEventListener('click', unlock, true)
      window.removeEventListener('keydown', unlock, true)
      enabled.current = false
      stop()
    }
  }, [scope, key, activate, stop])

  function toggle() {
    enabled.current = !enabled.current
    setOn(enabled.current)
    try { localStorage.setItem(key, enabled.current ? 'on' : 'off') } catch { /* Session only */ }
    if (enabled.current) activate()
    else { stop(); setBlocked(false) }
  }

  const play = useCallback((tone: Tone) => {
    const ctx = context.current
    if (!enabled.current || !ctx || ctx.state !== 'running') return
    try {
      const { notes, step, duration } = patterns[tone]
      const start = ctx.currentTime
      notes.forEach((frequency, i) => {
        const at = start + step * i
        const osc = ctx.createOscillator()
        const gain = ctx.createGain()
        osc.frequency.value = frequency
        gain.gain.setValueAtTime(0, at)
        gain.gain.linearRampToValueAtTime(.09, at + .012)
        gain.gain.exponentialRampToValueAtTime(.0001, at + duration)
        osc.connect(gain)
        gain.connect(ctx.destination)
        osc.start(at)
        osc.stop(at + duration)
      })
    } catch { setBlocked(true) }
  }, [])

  return { on, blocked, toggle, play }
}
