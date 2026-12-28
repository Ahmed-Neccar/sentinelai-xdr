/* Offline Chromium lab: real built Overview, no external network or real sensors. */
const { chromium } = require('playwright-core')
const assert = require('node:assert/strict')
const path = require('node:path')
const root = path.resolve('frontend/dist')
async function check(browser,width,lang,initialReduce) {
  const context = await browser.newContext({viewport:{width,height:800},reducedMotion:initialReduce?'reduce':'no-preference',serviceWorkers:'block'})
  const page = await context.newPage(), errors=[]
  page.on('pageerror',error=>errors.push(error.message))
  await page.addInitScript(lang=>{localStorage.setItem('sentinel-language',lang)},lang)
  await page.route('**/*',async route=>{
    const u=new URL(route.request().url()); if(u.origin!=='https://lab.invalid') return route.abort()
    const p=u.pathname
    if(p==='/'||/^\/assets\/[\w.-]+$/.test(p))return route.fulfill({path:path.join(root,p==='/'?'index.html':p)})
    if(p.endsWith('/auth/refresh'))return route.fulfill({json:{access_token:'synthetic',user:{id:'qa',organization_id:'lab',email:'qa@example.invalid',full_name:'Fixture',roles:['analyst']}}})
    if(p.endsWith('/dashboard/summary'))return route.fulfill({json:{event_count:1234,detection_count:2,open_cases:1}})
    if(p.endsWith('/detections'))return route.fulfill({json:{items:[{id:'fixture-critical',title:'Fixture critical',severity:'critical',created_at:'2026-12-28T12:00:00Z'},{id:'fixture-high',title:'Fixture high',severity:'high',created_at:'2026-12-28T12:01:00Z'}],total:2}})
    if(p.endsWith('/ingest/live/sessions'))return route.fulfill({json:[{id:'fixture-online',state:'online',host_name:'Synthetic sensor'}]})
    if(p.endsWith('/cases/pending-approvals')||p.endsWith('/cases/responses/recent'))return route.fulfill({json:{items:[],total:0,waiting_for_me:0}})
    if(p.endsWith('/ready'))return route.fulfill({json:{status:'ready',database:true,redis:true}})
    return route.fulfill({status:503,json:{detail:'Offline fixture'}})
  })
  try{
    await page.goto('https://lab.invalid/#/overview')
    await page.getByRole('meter').waitFor()
    await page.locator('.pulse-ring').waitFor()
    const before=await page.locator('.pulse-ring').evaluate(e=>getComputedStyle(e).animationName)
    if(!initialReduce){assert.notEqual(before,'none');await page.emulateMedia({reducedMotion:'reduce'})}
    await page.waitForFunction(()=>{const arc=document.querySelector('.risk-gauge svg circle:last-child');return getComputedStyle(document.querySelector('.pulse-ring')).animationName==='none' && Math.abs(parseFloat(arc.style.strokeDashoffset||getComputedStyle(arc).strokeDashoffset)-(2*Math.PI*52*.75)*.4)<.1},null,{timeout:500})
    const result=await page.evaluate(()=>{
      const meter=document.querySelector('.risk-gauge');const arc=meter.querySelector('svg circle:last-child');const fill=parseFloat(arc.style.strokeDashoffset||getComputedStyle(arc).strokeDashoffset)
      const pulse=document.querySelector('.pulse-ring');const cards=[...document.querySelectorAll('.bento-metric,.bento-card,.heading')];return {value:meter.getAttribute('aria-valuenow'),fill,target:(2*Math.PI*52*.75)*.4,pulse:getComputedStyle(pulse).animationName,activeAnimations:cards.flatMap(x=>x.getAnimations()).filter(x=>x.playState==='running').length}}
    )
    assert.equal(result.value,'60');assert.ok(Math.abs(result.fill-result.target)<.1);assert.equal(result.pulse,'none');assert.equal(result.activeAnimations,0);assert.deepEqual(errors,[])
    if(!initialReduce){await page.emulateMedia({reducedMotion:'no-preference'});await page.waitForFunction(()=>getComputedStyle(document.querySelector('.pulse-ring')).animationName!=='none')}
    console.log('PASS',JSON.stringify({width,lang,initialReduce,before,...result}))
  }finally{await context.close()}
}
(async()=>{const b=await chromium.launch({headless:true,...(process.env.CHROMIUM_EXECUTABLE?{executablePath:process.env.CHROMIUM_EXECUTABLE}:{channel:'chrome'})});try{for(const width of [360,1366])for(const lang of ['en','tr'])for(const reduce of [true,false])await check(b,width,lang,reduce)}finally{await b.close()}})().catch(e=>{console.error(e);process.exitCode=1})
