import { cleanup, render, screen, within } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import ResponseLifecycle from './ResponseLifecycle'
const {readFileSync}=await vi.importActual<{readFileSync:(path:string,encoding:'utf8')=>string}>('node:fs')
const design=(import.meta as ImportMeta & {dirname:string}).dirname+'/../../design/'
const tokens=readFileSync(design+'tokens.css','utf8')
const components=readFileSync(design+'components.css','utf8')

afterEach(cleanup)

it.each([
  ['en', 'Proposal', 'Approval', 'Dispatch', 'Execution', 'Completed', 'Failed', 'Current stage', 'Not reached'],
  ['tr', 'Öneri', 'Onay', 'Gönderim', 'Uygulama', 'Tamamlandı', 'Başarısız', 'Geçerli aşama', 'Ulaşılmadı'],
] as const)('keeps stage and status distinct and localized in %s', (
  language, proposal, approval, dispatch, execution, completed, failed, current, notReached,
) => {
  const { rerender } = render(<ResponseLifecycle language={language} action={{ status: 'approved', enforcement_status: 'failed' }}/>)
  let items = screen.getAllByRole('listitem')
  expect(within(items[0]).getByText(proposal)).toBeTruthy()
  expect(within(items[1]).getByText(approval)).toBeTruthy()
  expect(within(items[2]).getByText(dispatch)).toBeTruthy()
  expect(within(items[3]).getByText(execution)).toBeTruthy()
  expect(within(items[0]).getByText(completed)).toBeTruthy()
  expect(within(items[3]).getByText(failed).classList.contains('step-status')).toBe(true)
  expect(screen.getByRole('list').querySelector('[aria-current]')).toBeNull()
  if (language === 'tr') expect(items.map(item=>item.textContent).join(' ')).not.toMatch(/Completed|Failed|Current stage|Not reached/)
  rerender(<ResponseLifecycle language={language} action={{status:'proposed'}}/>)
  items=screen.getAllByRole('listitem')
  expect(items[0].getAttribute('aria-current')).toBe('step')
  expect(within(items[0]).getByText(current)).toBeTruthy()
  expect(within(items[3]).getByText(notReached)).toBeTruthy()
  expect(items.every(item=>item.querySelector('.step-dot')?.getAttribute('aria-hidden')==='true')).toBeTruthy()
})

function luminance(hex: string) {
  const full=hex.length===4?hex.slice(1).split('').map(c=>c+c).join(''):hex.slice(1)
  const rgb = full.match(/../g)!.map(part => parseInt(part, 16) / 255)
  const linear=rgb.map(v=>v<=0.04045?v/12.92:((v+0.055)/1.055)**2.4)
  return linear[0]*0.2126+linear[1]*0.7152+linear[2]*0.0722
}
function contrast(a: string,b: string) {
  const pair=[luminance(a),luminance(b)].sort((x,y)=>y-x)
  return (pair[0]+0.05)/(pair[1]+0.05)
}
function read(block:string, key:string) {
  return block.match(new RegExp('--'+key+':(#[0-9A-Fa-f]{6}|#[0-9A-Fa-f]{3})[;}]'))?.[1]
}
it.each(['dark','light','contrast'] as const)('uses source theme tokens with >=4.5:1 text contrast in %s',theme=>{
  const base=tokens.match(/:root\{([^}]+)\}/)?.[1]??''
  const variant=theme==='dark'?'':tokens.match(new RegExp('html\\[data-theme="'+theme+'"\\]\\{([^}]+)\\}'))?.[1]??''
  const token=(key:string)=>read(variant,key)??read(base,key)
  const bg=token('prism-bg')!
  for(const key of ['prism-text','prism-muted','prism-faint','prism-step-failure-text','prism-step-accent']){
    const fg=token(key)
    expect(fg,key).toBeTruthy()
    expect(contrast(fg!,bg),key).toBeGreaterThanOrEqual(4.5)
  }
  for (const key of ['prism-step-done-fill','prism-step-failed-fill']){
    const fg=token(key)
    expect(fg,key).toBeTruthy()
    expect(contrast('#FFFFFF',fg!),key).toBeGreaterThanOrEqual(4.5)
  }
  expect(components).toMatch(/\.stepper\{[^}]*background:var\(--prism-bg\)/)
  expect(components).toMatch(/\.step\.failed\{color:var\(--prism-step-failure-text\)/)
  expect(components).toMatch(/\.lifecycle-end\.bad\{color:var\(--prism-step-failure-text\)/)
})
