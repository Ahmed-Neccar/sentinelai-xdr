import { useState } from 'react'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { detections, type DetectionDetail } from '../../services/detections'
import ForensicDrawer from './ForensicDrawer'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

function Findings({ language }: { language: 'en' | 'tr' }) {
  const [id, select] = useState('')
  return <>
    {['first', 'second'].map(key => <button key={key} onClick={() => select(key)}>{key}</button>)}
    {id && <ForensicDrawer finding={{ id }} language={language} close={() => select('')} />}
  </>
}

it.each([
  ['en', 'Successful sign-in', 'No events are linked to this finding.', 'Close'],
  ['tr', 'Başarılı oturum açma', 'Bu bulguya bağlı olay yok.', 'Kapat'],
] as const)('opens the selected evidence and returns focus in %s', async (language, event, empty, close) => {
  vi.stubGlobal('matchMedia', () => ({ matches: true }))
  const detail: DetectionDetail = {
    id: 'second', title: 'Example', severity: 'low', status: 'open', created_at: '2026-01-01T00:00:00Z',
    evidence: { count: 3 },
    evidence_events: [{ id: 'one', event_type: 'auth.success', event_time: '2026-01-01T00:00:00Z', attributes: {} }],
  }
  const get = vi.spyOn(detections, 'get').mockResolvedValueOnce(detail)
    .mockResolvedValueOnce({ ...detail, evidence_events: [] })
  render(<Findings language={language} />)
  const trigger = screen.getByText('second')
  trigger.focus()
  fireEvent.click(trigger)
  expect(await screen.findByText('count')).toBeTruthy()
  expect(get).toHaveBeenCalledWith('second')
  expect(document.activeElement).toBe(screen.getByRole('button', { name: close }))
  fireEvent.keyDown(screen.getAllByRole('tab')[0], { key: 'ArrowRight' })
  expect(await screen.findByText(event)).toBeTruthy()
  await waitFor(() => expect(document.activeElement).toBe(screen.getAllByRole('tab')[1]))
  fireEvent.keyDown(document, { key: 'Escape' })
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(document.activeElement).toBe(trigger)
  fireEvent.click(trigger)
  fireEvent.click((await screen.findAllByRole('tab'))[1])
  expect(screen.getByRole('status').textContent).toBe(empty)
  fireEvent.click(screen.getByRole('button', { name: close }))
  expect(document.activeElement).toBe(trigger)
})

const sample: DetectionDetail = {
  id:'first', title:'Synthetic finding', severity:'low', status:'open',
  created_at:'2026-01-01T00:00:00Z', evidence_events:[],
}
for (const language of ['en','tr'] as const) {
  it.each([
    ['wrong finding', {...sample, id:'other'}],
    ['missing evidence list', {...sample, evidence_events:undefined}],
    ['broken evidence row', {...sample, evidence_events:[{id:'one'}]}],
    ['inconsistent event identities', {...sample, linked_events:['a'], evidence_events:[
      {id:'b', event_type:'auth.success', event_time:sample.created_at, attributes:{}},
    ]}],
  ] as const)('%s is unavailable in ' + language, async (_, value) => {
    vi.stubGlobal('matchMedia', () => ({matches:true}))
    vi.spyOn(detections, 'get').mockResolvedValue(value as unknown as DetectionDetail)
    render(<ForensicDrawer finding={{id:'first'}} language={language} close={vi.fn()}/>)
    expect((await screen.findByRole('alert')).textContent).toContain(
      language === 'tr' ? 'Bu bulgu yüklenemedi' : 'Unable to load this finding')
    expect(screen.queryByRole('tab')).toBeNull()
    expect(screen.queryByText(sample.title)).toBeNull()
  })
}

it('resets the selected finding and ignores its late response', async () => {
  vi.stubGlobal('matchMedia', () => ({matches:true}))
  let finish!: (value: DetectionDetail) => void
  const pending = new Promise<DetectionDetail>(resolve => {finish=resolve})
  vi.spyOn(detections,'get').mockResolvedValueOnce(sample).mockReturnValueOnce(pending)
    .mockResolvedValueOnce({...sample, id:'third', title:'Third finding'})
  const view = (id:string) => <ForensicDrawer finding={{id}} language="en" close={vi.fn()}/>
  const {rerender} = render(view('first'))
  expect(await screen.findByText(sample.title)).toBeTruthy()
  rerender(view('second'))
  expect(screen.queryByText(sample.title)).toBeNull()
  rerender(view('third'))
  expect(await screen.findByText('Third finding')).toBeTruthy()
  finish({...sample,id:'second',title:'Late finding'})
  await pending
  expect(screen.queryByText('Late finding')).toBeNull()
  expect(screen.getByText('Third finding')).toBeTruthy()
})

it('does not claim a copy when the clipboard is missing', async () => {
  vi.stubGlobal('matchMedia', () => ({matches:true}))
  vi.spyOn(detections,'get').mockResolvedValue(sample)
  const descriptor = Object.getOwnPropertyDescriptor(navigator,'clipboard')
  Object.defineProperty(navigator,'clipboard',{configurable:true,value:undefined})
  try {
    render(<ForensicDrawer finding={{id:'first'}} language="en" close={vi.fn()}/>)
    fireEvent.click((await screen.findAllByRole('tab'))[5])
    fireEvent.click(screen.getByRole('button',{name:'Copy JSON'}))
    expect((await screen.findByRole('alert')).textContent).toContain('Copy failed')
    expect(screen.queryByText('Copied')).toBeNull()
  } finally {
    if (descriptor) Object.defineProperty(navigator,'clipboard',descriptor)
    else Reflect.deleteProperty(navigator,'clipboard')
  }
})

it.each(['en', 'tr'] as const)('distinguishes a retained link from zero links in %s', async language => {
  vi.stubGlobal('matchMedia', () => ({matches:true}))
  vi.spyOn(detections, 'get').mockResolvedValue({...sample, linked_events:['missing']})
  render(<ForensicDrawer finding={{id:sample.id}} language={language} close={vi.fn()}/>)
  fireEvent.click((await screen.findAllByRole('tab'))[1])
  expect(screen.getByRole('status').textContent).toBe(language === 'tr'
    ? 'Bazı bağlı olayların ayrıntıları alınamadı.' : 'Some linked event details are unavailable.')
  expect(screen.queryByText(/No events are linked|Bu bulguya bağlı olay yok/)).toBeNull()
})

it('shows a rejected clipboard write and allows a successful retry', async () => {
  vi.stubGlobal('matchMedia', () => ({matches:true}))
  vi.spyOn(detections, 'get').mockResolvedValue(sample)
  const descriptor = Object.getOwnPropertyDescriptor(navigator, 'clipboard')
  const writeText = vi.fn().mockRejectedValueOnce(new Error('unavailable')).mockResolvedValueOnce(undefined)
  Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText}})
  try {
    render(<ForensicDrawer finding={{id:sample.id}} language="en" close={vi.fn()}/>)
    fireEvent.click((await screen.findAllByRole('tab'))[5])
    fireEvent.click(screen.getByRole('button',{name:'Copy JSON'}))
    expect((await screen.findByRole('alert')).textContent).toContain('Copy failed')
    fireEvent.click(screen.getByRole('button',{name:'Copy JSON'}))
    expect(await screen.findByRole('button',{name:'Copied'})).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(writeText).toHaveBeenLastCalledWith(JSON.stringify(sample, null, 2))
  } finally {
    if (descriptor) Object.defineProperty(navigator,'clipboard',descriptor)
    else Reflect.deleteProperty(navigator,'clipboard')
  }
})
