import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import EventViews, { histogram, type View } from './EventViews'
import { eventPath } from './eventPath'

afterEach(() => { cleanup(); localStorage.clear() })

it('buckets both boundaries once and excludes invalid and outside timestamps', () => {
  const end = 86400000
  const result = histogram([-1, 0, 7200000, end, end+1, NaN], '24h', end)
  expect(result.counts).toEqual([1,1,0,0,0,0,0,0,0,0,0,1])
  expect(histogram([42,42], 'all', end).counts[11]).toBe(2)
})

it('encodes all supported server filters', () => {
  const params = new URL(eventPath('a+b','24h',86400000,{query:'test & demo',severity:'low',type:'auth.success'}),'https://example.test').searchParams
  expect(params.get('q')).toBe('test & demo')
  expect(params.get('severity')).toBe('low')
  expect(params.get('event_type')).toBe('auth.success')
})

const view: View = { host:'Demo', range:'24h', query:'auth', severity:'low', type:'auth.success', source:'', hidden:['TIME'] }
it.each(['tr','en'] as const)('restores scoped filters and columns after reopening in %s', language => {
  const apply=vi.fn()
  const show=(key:string)=>render(<EventViews language={language} storageKey={key} columns={['SOURCE','TIME']} view={view} apply={apply} times={[123456789]} total={1} now={123456789}/>)
  show('org1.user1')
  fireEvent.change(screen.getByRole('textbox',{name:/View name|Görünüm adı/}),{target:{value:'Demo 24'}})
  fireEvent.submit(screen.getByRole('textbox',{name:/View name|Görünüm adı/}).closest('form')!)
  expect(localStorage.getItem('org1.user1')).not.toContain('123456789')
  cleanup()
  show('org2.user1')
  expect(screen.queryByText('Demo 24')).toBeNull()
  cleanup()
  show('org1.user1')
  fireEvent.click(screen.getByText('Demo 24'))
  expect(apply).toHaveBeenCalledWith(expect.objectContaining(view))
  fireEvent.click(screen.getByRole('button',{name:/^(Delete|Sil) Demo 24/}))
  expect(screen.queryByText('Demo 24')).toBeNull()
})
