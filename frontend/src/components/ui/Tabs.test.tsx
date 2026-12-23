// @vitest-environment jsdom
import { useState } from 'react'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import Tabs from './Tabs'

afterEach(cleanup)

function Example() {
  const [active, setActive] = useState('one')
  return (
    <Tabs
      label="Example"
      active={active}
      onChange={setActive}
      items={[
        { id: 'one', label: 'First', content: 'First text' },
        { id: 'two', label: 'Second', content: 'Second text' },
      ]}
    />
  )
}

it('keeps only the selected text panel in the tab order during arrow navigation', async () => {
  render(<Example />)
  const tabs = screen.getAllByRole('tab')
  const panels = screen.getAllByRole('tabpanel', { hidden: true })

  function checkPanel(selected: number) {
    expect(screen.getByRole('tabpanel')).toBe(panels[selected])
    panels.forEach((panel, index) => {
      expect(panel.hidden).toBe(index !== selected)
      expect(panel.tabIndex).toBe(index === selected ? 0 : -1)
    })
    panels[selected].focus()
    expect(document.activeElement).toBe(panels[selected])
  }

  checkPanel(0)
  for (const [key, from, to] of [['ArrowRight', 0, 1], ['ArrowLeft', 1, 0], ['End', 0, 1], ['Home', 1, 0]] as const) {
    tabs[from].focus()
    fireEvent.keyDown(tabs[from], { key })
    await waitFor(() => expect(document.activeElement).toBe(tabs[to]))
    expect(screen.getByRole('tab', { selected: true })).toBe(tabs[to])
    checkPanel(to)
  }
})

it('names each tab and its active panel using only the label', () => {
  render(<Example />)
  for (const [name, number] of [['First', '01'], ['Second', '02']]) {
    const tab = screen.getByRole('tab', { name })
    expect(tab.textContent).toContain(number)
    fireEvent.click(tab)
    const panel = screen.getByRole('tabpanel', { name })
    expect(panel.getAttribute('aria-labelledby')).toBe(tab.id)
  }
})

it.each(['ArrowLeft', 'ArrowRight'])('leaves Alt+%s to the browser', async key => {
  render(<Example />)
  const first = screen.getByRole('tab', { selected: true })
  first.focus()
  const event = new KeyboardEvent('keydown', { key, altKey: true, bubbles: true, cancelable: true })
  fireEvent(first, event)
  expect(event.defaultPrevented).toBe(false)
  await new Promise<void>(resolve => requestAnimationFrame(() => resolve()))
  expect(screen.getByRole('tab', { selected: true })).toBe(first)
  expect(document.activeElement).toBe(first)
})

it.each([true, false])('respects focus at the animation frame (left tab list: %s)', leftList => {
  render(<><Example /><button>Outside</button></>)
  const [first, second] = screen.getAllByRole('tab')
  const outside = screen.getByRole('button', { name: 'Outside' })
  const frame = vi.spyOn(window, 'requestAnimationFrame').mockImplementation(() => 1)
  try {
    first.focus()
    fireEvent.keyDown(first, { key: 'ArrowRight' })
    expect(screen.getByRole('tab', { selected: true })).toBe(second)
    expect(document.activeElement).toBe(first)
    if (leftList) outside.focus()
    expect(frame).toHaveBeenCalledTimes(1)
    frame.mock.calls[0][0](0)
    expect(document.activeElement).toBe(leftList ? outside : second)
  } finally {
    frame.mockRestore()
  }
})
