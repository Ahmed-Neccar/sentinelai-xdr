import { expect, it } from 'vitest'

it('keeps the mobile toast dismissible and limits rail motion to normal preferences', async () => {
  const moduleName = 'node:fs'
  const fs = await import(/* @vite-ignore */ moduleName)
  const file = 'src/design/motion.css'
  const style = document.createElement('style')
  style.textContent = fs.readFileSync(fs.existsSync(file) ? file : 'frontend/' + file, 'utf8')
  document.head.append(style)
  try {
    const rules = Array.from(style.sheet!.cssRules)
    const media = (query: string) => rules.find(rule => rule instanceof CSSMediaRule &&
      rule.conditionText === query)?.cssText
    const mobile = media('(max-width: 700px)')
    expect(mobile).toContain('max-width: calc(100% - 24px)')
    const toastButton = Array.from((rules.find(rule => rule instanceof CSSMediaRule && rule.conditionText === '(max-width: 700px)') as CSSMediaRule).cssRules).find(rule => rule instanceof CSSStyleRule && rule.selectorText === '.toast button') as CSSStyleRule
    // CSSOM may serialize equal min-width/min-height as min-size.
    expect(toastButton.style.getPropertyValue('min-width')).toBe('44px')
    expect(toastButton.style.getPropertyValue('min-height')).toBe('44px')
    expect(mobile).toContain('overflow: auto')
    // jsdom has no viewport layout. Apply the mobile declarations explicitly.
    const mobileRules = rules.find(rule => rule instanceof CSSMediaRule &&
      rule.conditionText === '(max-width: 700px)') as CSSMediaRule
    const applied = document.createElement('style')
    applied.textContent = Array.from(mobileRules.cssRules, rule => rule.cssText).join('\n')
    const toast = document.createElement('div')
    toast.className = 'toast'
    const message = document.createElement('span')
    const close = document.createElement('button')
    toast.append(message, close)
    document.head.append(applied)
    document.body.append(toast)
    try {
      expect(getComputedStyle(message).overflow).toBe('auto')
      expect(getComputedStyle(toast).overflow).not.toBe('auto')
      expect(getComputedStyle(close).minWidth).toBe('44px')
      expect(getComputedStyle(close).minHeight).toBe('44px')
      expect(getComputedStyle(toast).alignItems).toBe('flex-start')
    } finally {
      applied.remove()
      toast.remove()
    }
    const normal = media('(prefers-reduced-motion: no-preference)')
    expect(normal).toContain('animation: rail-in')
    expect(normal).toContain('animation-name: lift-in')
    const reduced = media('(prefers-reduced-motion: reduce)')
    expect(reduced).toContain('animation: none !important')
    expect(reduced).toContain('transition: none !important')
  } finally {
    style.remove()
  }
})
