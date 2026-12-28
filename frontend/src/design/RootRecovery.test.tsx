// @vitest-environment jsdom
import {cleanup,render,screen} from '@testing-library/react'
import {afterEach,expect,it,vi} from 'vitest'
import {RootRecovery} from './RootRecovery'
afterEach(()=>{cleanup();vi.restoreAllMocks()})
function Broken():never { throw new Error('private synthetic payload') }
it('shows ordinary content without a recovery screen',()=>{
  render(<RootRecovery><h2>Working fixture</h2></RootRecovery>)
  expect(screen.getByText('Working fixture')).toBeTruthy()
  expect(screen.queryByRole('alert')).toBeNull()
})
it('replaces the broken tree with generic bilingual recovery, not exception text',()=>{
  vi.spyOn(console,'error').mockImplementation(()=>{})
  render(<RootRecovery><h2>Stale fixture</h2><Broken/></RootRecovery>)
  expect(screen.queryByText('Stale fixture')).toBeNull()
  expect(screen.queryByText('private synthetic payload')).toBeNull()
  expect(screen.getByRole('alert').textContent).toContain('could not display')
  expect(screen.getByRole('alert').textContent).toContain('görüntülenemedi')
  expect(document.activeElement).toBe(screen.getByRole('heading',{name:'SentinelAI XDR'}))
  expect(screen.getByRole('button',{name:'Reload / Yeniden yükle'})).toBeTruthy()
})
