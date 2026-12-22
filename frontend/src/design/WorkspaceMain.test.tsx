import { cleanup, render } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { WorkspaceMain } from './WorkspaceMain'

it('updates the tab on language changes and restores it on sign-out', () => {
  const original = document.title
  const page = (label: string) => <WorkspaceMain section="Events" label={label}>{null}</WorkspaceMain>
  const view = render(page('Events'))
  expect(document.title).toBe('Events · SentinelAI XDR')
  view.rerender(page('Olaylar'))
  expect(document.title).toBe('Olaylar · SentinelAI XDR')
  view.unmount()
  expect(document.title).toBe(original)
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

it('keeps keyboard focus across navigation and cancels pending motion immediately', () => {
  const media = Object.assign(new EventTarget(), { matches: false })
  vi.stubGlobal('matchMedia', () => media)
  const cancel = vi.fn()
  const animate = vi.fn(() => ({ cancel }))
  const page = (section: string) => <WorkspaceMain section={section} label={section}>
    <header><button>Menu</button></header>
    <div className="content" ref={node => {
      if (node) Object.defineProperty(node, 'animate', { configurable: true, value: animate })
    }} />
  </WorkspaceMain>
  const view = render(page('Events'))
  const menu = view.getByRole('button')
  menu.focus()
  view.rerender(page('Events'))
  expect(animate).toHaveBeenCalledTimes(1)
  view.rerender(page('Cases'))
  expect(document.activeElement).toBe(menu)
  expect(cancel).toHaveBeenCalledTimes(1)
  media.matches = true
  media.dispatchEvent(new Event('change'))
  expect(cancel).toHaveBeenCalledTimes(2)
  view.rerender(page('Hosts'))
  expect(animate).toHaveBeenCalledTimes(2)
  media.matches = false
  view.rerender(page('Overview'))
  expect(animate).toHaveBeenCalledTimes(3)
  view.unmount()
  expect(cancel).toHaveBeenCalledTimes(3)
})
