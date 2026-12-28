/* Run from repository root after npm run build in frontend; playwright-core and Chromium required.
 * Set CHROMIUM_EXECUTABLE for a local Chromium executable. No live API, data or network. */
const { chromium } = require('playwright-core')
const assert = require('node:assert/strict')
const path = require('node:path')
const host = 'host-'+'x'.repeat(215)
const target = 'lab-'+'y'.repeat(216)
const identity = {
  id:'00000000-0000-4000-8000-000000000091',
  organization_id:'00000000-0000-4000-8000-000000000092',
  email:'reflow@example.invalid',full_name:'Reflow fixture',roles:['analyst'],is_active:true
}
async function exercise(browser,width,theme,language,long) {
  const context = await browser.newContext({viewport:{width,height:800},reducedMotion:'reduce',serviceWorkers:'block'})
  const page=await context.newPage()
  const label=long?host:'lab-host'
  const responseTarget=long?target:'lab-target'
  const errors=[]
  page.on('pageerror',error=>errors.push(error.message))
  try {
    await page.addInitScript(({theme,language})=>{
      localStorage.setItem('sentinel-theme',theme)
      localStorage.setItem('sentinel-language',language)
    },{theme,language})
    await page.route('**/*',route=>{
      const u=new URL(route.request().url())
      if(u.origin!=='https://lab.invalid') return route.abort()
      const p=u.pathname
      if(p==='/'||/^\/assets\/[\w.-]+$/.test(p))
        return route.fulfill({path:path.join('frontend/dist',p==='/'?'index.html':p)})
      if(p.endsWith('/auth/refresh'))return route.fulfill({json:{access_token:'synthetic',user:identity}})
      if(p.endsWith('/dashboard/summary'))return route.fulfill({json:{event_count:100,detection_count:0,open_cases:0}})
      if(p.endsWith('/ingest/live/sessions'))return route.fulfill({json:[{id:'synthetic-sensor',state:'online',host_name:label,last_heartbeat_at:'2026-12-28T10:00:00Z'}]})
      if(p.endsWith('/cases/responses/recent'))return route.fulfill({json:{items:[{id:'synthetic-response',status:'proposed',action_type:'isolate_host',target:responseTarget,created_at:'2026-12-28T10:00:00Z'}]}})
      if(p.endsWith('/detections')||p.endsWith('/cases/pending-approvals'))return route.fulfill({json:{items:[],total:0,waiting_for_me:0}})
      if(p.endsWith('/ready'))return route.fulfill({json:{status:'ready',database:true,redis:true}})
      return route.fulfill({status:503,json:{detail:'Offline fixture'}})
    })
    await page.goto('https://lab.invalid/#/overview')
    const sensor=page.locator('.sensor-health li b').filter({hasText:label})
    const action=page.locator('.action-list li code').filter({hasText:responseTarget})
    await sensor.waitFor();await action.waitFor()
    await page.evaluate(()=>document.fonts.ready)
    assert.equal(await sensor.textContent(),label)
    assert.equal(await action.textContent(),responseTarget)
    const geometry=await page.evaluate(()=>{
      const bounds=(s)=>{
        const el=document.querySelector(s),range=document.createRange()
        range.selectNodeContents(el)
        const card=el.closest('section').getBoundingClientRect()
        const rects=[...range.getClientRects()]
        return {left:card.left,right:card.right,textLeft:Math.min(...rects.map(r=>r.left)),textRight:Math.max(...rects.map(r=>r.right)),lines:rects.length}
      }
      return {viewport:innerWidth,documentWidth:document.documentElement.scrollWidth,theme:document.documentElement.dataset.theme,
        host:bounds('.sensor-health li b'),target:bounds('.action-list li code')}
    })
    assert.equal(geometry.theme,theme)
    assert.deepEqual(errors,[])
    assert(geometry.documentWidth<=width+1, JSON.stringify(geometry))
    for(const value of [geometry.host,geometry.target])assert(value.textLeft>=value.left-1&&value.textRight<=value.right+1, JSON.stringify(geometry))
    if(long)assert(geometry.host.lines>1&&geometry.target.lines>1)
    return geometry
  }finally{await context.close()}
}
async function run(){
  const browser=await chromium.launch({headless:true,...(process.env.CHROMIUM_EXECUTABLE?{executablePath:process.env.CHROMIUM_EXECUTABLE}:{channel:'chrome'})})
  let failures=0
  try{
    for(const width of [320,360,1366])for(const theme of ['dark','light','contrast'])for(const language of ['en','tr'])for(const long of [true,false]){
      const label=[width,theme,language,long?'long':'normal'].join(' ')
      try{console.log('PASS',label,JSON.stringify(await exercise(browser,width,theme,language,long)))}
      catch(error){failures++;console.error('FAIL',label,error.message)}
    }
  }finally{await browser.close()}
  if(failures)process.exitCode=1
}
run().catch(error=>{console.error(error);process.exitCode=1})

