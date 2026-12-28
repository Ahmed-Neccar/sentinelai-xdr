import {act, cleanup, fireEvent, render, screen, within} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'

const user={id:'00000000-0000-4000-8000-000000000091',organization_id:'00000000-0000-4000-8000-000000000092',email:'dialog@example.invalid',full_name:'Dialog fixture',roles:['analyst'],is_active:true}
const row={id:'00000000-0000-4000-8000-000000000093',event_time:'2026-12-28T10:00:00Z',event_type:'process.start',severity:'informational',host_id:'dialog-fixture',attributes:{process_name:'C:/lab/example.exe'}}
afterEach(()=>{
  cleanup();vi.useRealTimers();vi.unstubAllGlobals();vi.restoreAllMocks()
  localStorage.clear();history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')
})
async function mount(language:string){
  vi.useFakeTimers()
  localStorage.setItem('sentinel-language',language)
  history.replaceState(null,'','#/events')
  vi.stubGlobal('fetch',vi.fn(async(url:string)=>{
    if(url==='/api/v1/auth/refresh')return Response.json({access_token:'dialog-fixture',user})
    if(url.startsWith('/api/v1/events?'))return Response.json({items:[row],total:1,page:1,page_size:100})
    if(url.startsWith('/api/v1/detections?'))return Response.json({items:[],total:0})
    if(url==='/api/v1/cases/pending-approvals')return Response.json({items:[],waiting_for_me:0})
    return Response.json({},{status:503})
  }))
  const view=render(<App/>)
  await act(async()=>{await vi.advanceTimersByTimeAsync(0)})
  const tableRow=view.container.querySelector<HTMLTableRowElement>('.table-wrap tbody tr')
  expect(tableRow).not.toBeNull()
  return tableRow!
}

for(const lang of ['en','tr']){
  it(lang+' exposes a native keyboard-operable event detail trigger',async()=>{
    const tableRow=await mount(lang)
    const trigger=tableRow.querySelector<HTMLButtonElement>('button[aria-haspopup="dialog"]')
    expect(trigger).not.toBeNull()
    trigger!.focus()
    fireEvent.click(trigger!)
    expect(document.querySelector('.event-detail')).not.toBeNull()
  })
  it(lang+' labels the event modal with its actual heading',async()=>{
    const tableRow=await mount(lang)
    fireEvent.click(tableRow)
    const detail=document.querySelector<HTMLElement>('.event-detail')!
    expect(detail).not.toBeNull()
    const heading=within(detail).getByRole('heading',{level:2})
    const dialog=screen.getByRole('dialog',{name:heading.textContent!})
    expect(dialog).toBe(detail)
    expect(dialog.getAttribute('aria-modal')).toBe('true')
  })
  it(lang+' moves focus inside, closes on Escape and restores event trigger focus',async()=>{
    const tableRow=await mount(lang)
    fireEvent.click(tableRow)
    const detail=document.querySelector<HTMLElement>('.event-detail')!
    expect(detail).not.toBeNull()
    expect(detail.contains(document.activeElement)).toBe(true)
    fireEvent.keyDown(document.activeElement!,{key:'Escape'})
    expect(document.querySelector('.event-detail')).toBeNull()
    expect(document.activeElement).toBe(tableRow.querySelector('button[aria-haspopup="dialog"]'))
  })
  it(lang+' wraps Tab between the close control and final disclosure',async()=>{
    const tableRow=await mount(lang)
    fireEvent.click(tableRow)
    const detail=document.querySelector<HTMLElement>('.event-detail')!
    const close=detail.querySelector<HTMLButtonElement>('button.icon-button')!
    const disclosures=detail.querySelectorAll<HTMLElement>('summary')
    const last=disclosures[disclosures.length-1]
    expect(document.activeElement).toBe(close)
    fireEvent.keyDown(close,{key:'Tab',shiftKey:true})
    expect(document.activeElement).toBe(last)
    fireEvent.keyDown(last,{key:'Tab'})
    expect(document.activeElement).toBe(close)
    tableRow.querySelector<HTMLButtonElement>('button[aria-haspopup="dialog"]')!.focus()
    expect(document.activeElement).toBe(close)
  })
  it(lang+' keeps mouse close functional and does not remove the event row',async()=>{
    const tableRow=await mount(lang)
    fireEvent.click(tableRow)
    const detail=document.querySelector<HTMLElement>('.event-detail')!
    const close=detail.querySelector<HTMLButtonElement>('button.icon-button')!
    fireEvent.click(close)
    expect(document.querySelector('.event-detail')).toBeNull()
    expect(tableRow.isConnected).toBe(true)
  })
}
