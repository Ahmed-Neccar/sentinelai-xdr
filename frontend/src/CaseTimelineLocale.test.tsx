import {cleanup, fireEvent, render, screen, within} from '@testing-library/react'
import {afterEach, expect, it, vi} from 'vitest'
import App from './App'
import {setAccessToken, setHttpLanguage} from './services/http'
import fixture from './features/cases/priorityRouterFixture.json'

const id='00000000-0000-0000-0000-0000000000de'
const title='Synthetic timeline locale case'
const event={id:'00000000-0000-0000-0000-0000000000e1',event_time:'2026-12-27T11:02:03Z',event_type:'auth.success',host_id:'offline-locale-host',attributes:{username:'synthetic-reader'}}
const finding={id:'00000000-0000-0000-0000-0000000000f1',title:'Synthetic linked finding',severity:'high',created_at:event.event_time,summary:'Offline fixture only',evidence:{},events:[event]}
const detail={...fixture.get,id,title}
const row={id,title,status:detail.status,severity:detail.severity,priority:detail.priority,updated_at:detail.updated_at,assigned_to:null}
const reader={id:'synthetic-locale-reader',organization_id:'synthetic-org',full_name:'Offline reader',email:'reader@example.invalid',roles:['auditor'],is_active:true}
const labels={
 en:{language:'Interface language',heading:'Event timeline',relationships:'Relationships',caption:'Device, user and event relationships',columns:['Device','User','Event','ID'],empty:'No linked findings. This case may have been created manually.',close:'Close'},
 tr:{language:'Arayüz dili',heading:'Olay zaman çizelgesi',relationships:'İlişkiler',caption:'Cihaz, kullanıcı ve olay ilişkileri',columns:['Cihaz','Kullanıcı','Olay','Kimlik'],empty:'Bağlı bulgu yok. Bu vaka elle oluşturulmuş olabilir.',close:'Kapat'},
}
type Locale=keyof typeof labels

afterEach(()=>{cleanup();vi.unstubAllGlobals();localStorage.clear();history.replaceState(null,'','#/');setAccessToken('');setHttpLanguage('en')})

function start(language:Locale,populated:boolean){
 localStorage.setItem('sentinel-language',language)
 history.replaceState(null,'','#/cases')
 const reads:string[]=[],unexpected:string[]=[]
 // The local auth bootstrap is inert; every case access is a synthetic GET.
 vi.stubGlobal('fetch',vi.fn(async(input:RequestInfo|URL,init?:RequestInit)=>{
  const url=new URL(String(input),'https://synthetic.invalid'),method=init?.method??'GET',path=url.pathname
  if(url.origin==='https://synthetic.invalid'&&method==='POST'&&path==='/api/v1/auth/refresh')return Response.json({access_token:'synthetic-session',user:reader})
  if(url.origin==='https://synthetic.invalid'&&method==='GET'){
   if(path==='/api/v1/cases')return Response.json({items:[row],page:1,page_size:100,total:1})
   if(path==='/api/v1/cases/pending-approvals')return Response.json({items:[],waiting_for_me:0})
   if(path==='/api/v1/detections')return Response.json({items:[],page:1,page_size:30,total:0})
   if(path==='/api/v1/cases/'+id){reads.push(method+' '+path);return Response.json({...detail,detections:populated?[finding]:[]})}
  }
  unexpected.push(method+' '+url.href)
  throw Error('Unexpected synthetic request')
 }))
 render(<App/>)
 return {open:async()=>{
  fireEvent.click(await screen.findByRole('button',{name:title}))
  return within(await screen.findByRole('dialog',{name:title}))
 },assertReads:(n:number)=>{expect(reads).toEqual(Array(n).fill('GET /api/v1/cases/'+id));expect(unexpected).toEqual([])}}
}

async function assertTimeline(q:ReturnType<typeof within>,locale:Locale){
 const t=labels[locale],other=labels[locale==='en'?'tr':'en']
 const heading=await q.findByRole('heading',{name:t.heading})
 expect(q.queryByRole('heading',{name:other.heading})).toBeNull()
 const section=within(heading.closest('section')!)
 // Use the actual case timeline (not the separate EvidenceSummary).
 const eventButton=section.getByRole('button',{name:event.event_time+' · '+event.event_type+' · '+event.host_id})
 expect(eventButton.getAttribute('aria-pressed')).toBe('false')
 fireEvent.click(eventButton)
 expect(eventButton.getAttribute('aria-pressed')).toBe('true')
 expect(section.getByText(JSON.stringify(event,null,2),{normalizer:s=>s})).toBeTruthy()
 const summary=section.getByText(t.relationships,{exact:true})
 expect(section.queryByText(other.relationships,{exact:true})).toBeNull()
 const disclosure=summary.closest('details')!
 expect(disclosure.open).toBe(false)
 fireEvent.click(summary)
 expect(disclosure.open).toBe(true)
 const table=section.getByRole('table',{name:t.caption})
 expect(within(table).getAllByRole('columnheader').map(h=>h.textContent)).toEqual(t.columns)
 expect(within(table).getAllByRole('cell').map(c=>c.textContent)).toEqual([event.host_id,event.attributes.username,event.event_type,event.id])
}

for(const locale of ['en','tr'] as const){
 it(locale+' nonempty case localizes timeline and relationship semantics without changing evidence',async()=>{
  const app=start(locale,true),q=await app.open()
  await assertTimeline(q,locale)
  app.assertReads(1)
 })
 it(locale+' valid empty case has no fabricated timeline or relationship table',async()=>{
  const app=start(locale,false),q=await app.open()
  await q.findByText(labels[locale].empty,{exact:true})
  for(const t of Object.values(labels)){
   expect(q.queryByRole('heading',{name:t.heading})).toBeNull()
   expect(q.queryByText(t.relationships,{exact:true})).toBeNull()
   expect(q.queryByRole('table',{name:t.caption,hidden:true})).toBeNull()
  }
  app.assertReads(1)
 })
 it(locale+' switches interface language and reopens the same nonempty case',async()=>{
  const next=locale==='en'?'tr':'en'
  const app=start(locale,true),q=await app.open()
  // Close the modal before using the actual top-level language control.
  await q.findByText(finding.title,{exact:true})
  fireEvent.click(q.getByRole('button',{name:labels[locale].close}))
  expect(screen.queryByRole('dialog',{name:title})).toBeNull()
  fireEvent.change(screen.getByRole('combobox',{name:labels[locale].language}),{target:{value:next}})
  expect(document.documentElement.lang).toBe(next)
  const reopened=await app.open()
  await assertTimeline(reopened,next)
  app.assertReads(2)
 })
}
