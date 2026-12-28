/* Offline built Overview risk snapshot: malformed response must not become confirmed zero. */
const {chromium}=require('playwright-core');const assert=require('node:assert/strict');const path=require('node:path');const root=path.resolve('frontend/dist')
async function check(browser,lang,width){
 const c=await browser.newContext({viewport:{width,height:800},reducedMotion:'reduce',serviceWorkers:'block'})
 const p=await c.newPage(),errors=[];p.on('pageerror',e=>errors.push(e.message));let items=[{id:'fixture-id',title:'Synthetic high',severity:'high',created_at:'2026-12-28T12:00:00Z'}];let polls=0
 await p.addInitScript(lang=>localStorage.setItem('sentinel-language',lang),lang)
 await p.route('**/*',async r=>{
  const u=new URL(r.request().url());if(u.origin!=='https://lab.invalid')return r.abort();const k=u.pathname
  if(k==='/'||/^\/assets\/[\w.-]+$/.test(k))return r.fulfill({path:path.join(root,k==='/'?'index.html':k)})
  if(k.endsWith('/auth/refresh'))return r.fulfill({json:{access_token:'synthetic',user:{id:'qa',organization_id:'lab',email:'qa@example.invalid',full_name:'Fixture',roles:['analyst']}}})
  if(k.endsWith('/dashboard/summary'))return r.fulfill({json:{event_count:10,detection_count:1,open_cases:0}})
  if(k.endsWith('/detections')){polls++;return r.fulfill({json:{items,total:items.length}})}
  if(k.endsWith('/ingest/live/sessions'))return r.fulfill({json:[]})
  if(k.endsWith('/cases/pending-approvals')||k.endsWith('/cases/responses/recent'))return r.fulfill({json:{items:[],total:0,waiting_for_me:0}})
  return r.fulfill({status:503,json:{detail:'Offline fixture'}})
 })
 try{
  await p.clock.install();await p.goto('https://lab.invalid/#/overview');const meter=p.getByRole('meter');await meter.waitFor();assert.equal(await meter.getAttribute('aria-valuenow'),'20')
  const old=polls;items=[{...items[0],severity:'invalid'}];await p.clock.fastForward(15001);await p.waitForFunction(()=>document.querySelector('[role=meter]')?.getAttribute('aria-label')?.includes(document.documentElement.lang==='tr'?'Son doğrulanan':'Last confirmed')||/Son doğrulanan|Last confirmed/.test(document.querySelector('[role=meter]')?.getAttribute('aria-label')||''));assert.ok(polls>old);assert.equal(await meter.getAttribute('aria-valuenow'),'20')
  items=[];await p.clock.fastForward(15001);await p.waitForFunction(()=>document.querySelector('[role=meter]')?.getAttribute('aria-valuenow')==='0');assert.ok(!/Son doğrulanan|Last confirmed/.test(await meter.getAttribute('aria-label')));assert.deepEqual(errors,[]);console.log('PASS',lang,width,'20 → stale 20 → valid zero',polls)
 }finally{await c.close()}
}
(async()=>{const b=await chromium.launch({headless:true,...(process.env.CHROMIUM_EXECUTABLE?{executablePath:process.env.CHROMIUM_EXECUTABLE}:{channel:'chrome'})});try{for(const lang of ['en','tr'])for(const width of [360,1366])await check(b,lang,width)}finally{await b.close()}})().catch(e=>{console.error(e);process.exitCode=1})
