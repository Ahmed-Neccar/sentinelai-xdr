// @vitest-environment jsdom
import { useState } from 'react'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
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
  for (const [key, from, to] of [['ArrowRight', 0, 1], ['ArrowLeft', 1, 0]] as const) {
    tabs[from].focus()
    fireEvent.keyDown(tabs[from], { key })
    await waitFor(() => expect(document.activeElement).toBe(tabs[to]))
    expect(screen.getByRole('tab', { selected: true })).toBe(tabs[to])
    checkPanel(to)
  }
})
