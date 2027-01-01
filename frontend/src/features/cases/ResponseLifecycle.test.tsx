import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import ResponseLifecycle, { OfflineLock, SimulationEnd } from './ResponseLifecycle'

afterEach(cleanup)

it.each([
  ['en', 'Response action progress', 'Rejected before it was approved', 'The target sensor is offline. Actions are locked until it reports again.'],
  ['tr', 'Müdahale eyleminin ilerleyişi', 'Onaylanmadan reddedildi', 'Hedef sensör çevrimdışı. Yeniden bildirim yapana kadar eylemler kilitli.'],
] as const)('explains the offline lock and shows rejection feedback in %s', (language, label, rejection, lock) => {
  const view = render(<OfflineLock language={language} />)
  expect(screen.getByRole('alert').textContent?.trim()).toBe(lock)
  view.rerender(<ResponseLifecycle language={language} action={{ status: 'proposed' }} />)
  const steps = screen.getByRole('list', { name: label })
  expect(steps.querySelector('[aria-current="step"]')).toBe(steps.firstElementChild)
  view.rerender(<ResponseLifecycle language={language} action={{ status: 'rejected' }} />)
  expect(screen.getByText(rejection)).toBeTruthy()
})

it.each(['en', 'tr'] as const)('clears the active step after rejection in %s', language => {
  render(<ResponseLifecycle language={language} action={{ status: 'rejected' }} />)
  expect(screen.getByRole('list').querySelector('[aria-current]')).toBeNull()
})

it.each([['proposed','cancel'],['approved','cancel'],['simulated','rollback']])('confirms %s and excludes real actions', (status,step)=>{
 const transition=vi.fn()
 const confirm=vi.spyOn(window,'confirm').mockReturnValue(false)
 try{
  const view=(kind:string)=><SimulationEnd kind={kind} tr={false} busy={false} transition={transition} status={status}/>
  const {rerender}=render(view('isolate_host'))
  expect(screen.queryByRole('button')).toBeNull()
  rerender(view('simulate_host_isolation'))
  fireEvent.click(screen.getByRole('button'))
  expect(transition).not.toHaveBeenCalled()
  confirm.mockReturnValue(true)
  fireEvent.click(screen.getByRole('button'))
  expect(transition).toHaveBeenCalledWith(step)
 }finally{confirm.mockRestore()}
})

it.each([
 ['en', 'Reported as lifted. Current state has not been independently verified.'],
 ['tr', 'Kaldırıldığı bildirildi. Güncel durum ayrıca doğrulanmadı.'],
] as const)('describes recorded lifted status without claiming current state in %s', (language, expected) => {
 render(<ResponseLifecycle language={language} action={{status:'approved',enforcement_status:'removed'}} />)
 expect(screen.getByText(expected)).toBeTruthy()
})

it.each(['en','tr'] as const)('distinguishes missing confirmation, non-delivery and reported failure in %s', language => {
  const tr = language === 'tr'
  const lifecycle = (code:string, enforcement_status='failed') =>
    <ResponseLifecycle language={language} action={{status:'approved', enforcement_status, failure_code:code}}/>
  const view = render(lifecycle('timeout'))
  const stage = () => Array.from(screen.getByRole('list').children).map(el => el.textContent)
  expect(stage()[3]).toContain(tr ? 'Sonuç teyidi' : 'Confirmation')
  expect(screen.getByRole('status').textContent).toContain(tr ? 'bilinmiyor' : 'unknown whether')
  expect(screen.queryByText('It failed on the sensor')).toBeNull()
  view.rerender(lifecycle('not_delivered'))
  expect(stage()[2]).toContain(tr ? 'Başarısız' : 'Failed')
  expect(stage()[3]).toContain(tr ? 'Ulaşılmadı' : 'Not reached')
  expect(screen.getByRole('status').textContent).toContain(tr ? 'iletilemedi' : 'not delivered')
  view.rerender(lifecycle('reported_failure'))
  expect(screen.queryByRole('status')).toBeNull()
  expect(stage()[3]).toContain(tr ? 'Başarısız' : 'Failed')
  view.rerender(lifecycle('timeout', 'applied'))
  expect(screen.queryByRole('status')).toBeNull()
  expect(stage()[3]).toContain(tr ? 'Uygulama' : 'Execution')
})
