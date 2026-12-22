import { cleanup, fireEvent, render } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { WorkspaceNav } from './WorkspaceNav'

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

it('moves focus without activating pages or intercepting browser shortcuts', () => {
  const activate = vi.fn()
  const view = render(<WorkspaceNav label="Ana menü" section="Events">
    <button>Olaylar</button><button disabled>Users</button><button onClick={activate}>Vakalar</button>
  </WorkspaceNav>)
  const [first,,last] = view.getAllByRole('button')
  first.focus()
  for (const key of ['ArrowRight','ArrowDown','End','ArrowLeft']) {
    fireEvent.keyDown(first, {key})
    expect(document.activeElement).toBe(last)
    fireEvent.keyDown(last, {key:'ArrowLeft',altKey:true})
    expect(document.activeElement).toBe(last)
    fireEvent.keyDown(last, {key:'Home'})
    expect(document.activeElement).toBe(first)
  }
  expect(activate).not.toHaveBeenCalled()
})

it('reveals clipped tabs on navigation and resize without moving keyboard focus', () => {
  let resize = () => {}
  const disconnect = vi.fn()
  vi.stubGlobal('ResizeObserver', class {
    constructor(callback: () => void) { resize = callback }
    observe() {}
    disconnect = disconnect
  })
  const page = (section: string) => <WorkspaceNav label="Menu" section={section}>
    {['A','B'].map(name => <button key={name} aria-current={name === section ? 'page' : undefined}>{name}</button>)}
  </WorkspaceNav>
  const view = render(page('A'))
  const nav = view.getByRole('navigation')
  const [a,b] = view.getAllByRole('button')
  Object.defineProperties(nav, { scrollWidth: { value: 500 }, clientWidth: { value: 320 } })
  nav.getBoundingClientRect = () => new DOMRect(0,0,320,60)
  b.getBoundingClientRect = () => new DOMRect(300,0,80,60)
  view.rerender(page('B'))
  expect(nav.scrollLeft).toBe(60)
  expect(document.activeElement).toBe(document.body)
  a.focus()
  b.getBoundingClientRect = () => new DOMRect(-30,0,80,60)
  resize()
  expect(nav.scrollLeft).toBe(60)
  expect(document.activeElement).toBe(a)
  a.getBoundingClientRect = () => new DOMRect(-20,0,80,60)
  resize()
  expect(nav.scrollLeft).toBe(40)
  expect(document.activeElement).toBe(a)
  a.blur()
  resize()
  expect(nav.scrollLeft).toBe(10)
  view.unmount()
  expect(disconnect).toHaveBeenCalledTimes(2)
})

it('reveals keyboard focus even outside a menu section without ResizeObserver', () => {
  vi.stubGlobal('ResizeObserver', undefined)
  const view = render(<WorkspaceNav section="Settings" label="Menu"><button>Events</button></WorkspaceNav>)
  const nav = view.getByRole('navigation')
  const button = view.getByRole('button')
  Object.defineProperties(nav, { scrollWidth: { value: 520 }, clientWidth: { value: 320 } })
  nav.getBoundingClientRect = () => new DOMRect(0,0,320,48)
  button.getBoundingClientRect = () => new DOMRect(310,0,90,48)
  button.focus()
  expect(nav.scrollLeft).toBe(80)
  expect(document.activeElement).toBe(button)
})
