import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'
import { PagedRows } from './PagedRows'

afterEach(cleanup)

it('bounds the rendered rows and clamps the page when results shrink', () => {
  const view = (n: number) => <PagedRows language="tr" items={Array.from({length:n},(_,i)=>i)}>
    {rows => <ul>{rows.map(i=><li key={i}>{i}</li>)}</ul>}
  </PagedRows>
  const {rerender} = render(view(10000))
  expect(screen.getAllByRole('listitem')).toHaveLength(25)
  fireEvent.click(screen.getByRole('button',{name:'Sonraki'}))
  expect(screen.getByRole('status').textContent).toContain('26–50 / 10000')
  rerender(view(26))
  expect(screen.getByRole('listitem').textContent).toBe('25')
  rerender(view(1))
  expect(screen.getByRole('listitem').textContent).toBe('0')
  expect(screen.queryByRole('navigation')).toBeNull()
})
