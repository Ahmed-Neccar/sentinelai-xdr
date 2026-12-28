/* Offline built Chromium: malformed synthetic auth response, no real account/network. */
const {chromium}=require('playwright-core')
const assert=require('node:assert/strict')
const path=require('node:path')
const root=path.resolve('frontend/dist')
async function check(browser,width,lang){
  const context=await browser.newContext({viewport:{width,height:800},serviceWorkers:'block'})
  const page=await context.newPage()
  let fail=true, writes=0
  await page.addInitScript(lang=>localStorage.setItem('sentinel-language',lang),lang)
  await page.route('**/*',async route=>{
    const request=route.request(),u=new URL(request.url())
    if(u.origin!=='https://lab.invalid')return route.abort()
    const p=u.pathname
    if(p==='/'||/^\/assets\/[\w.-]+$/.test(p))return route.fulfill({path:path.join(root,p==='/'?'index.html':p)})
    if(p.endsWith('/auth/refresh'))return route.fulfill({json:{access_token:'synthetic-only',user:{id:'qa',organization_id:'lab',email:'qa@example.invalid',full_name:'Fixture',roles:fail?null:['analyst']}}})
    if(!['GET','HEAD','OPTIONS'].includes(request.method()))writes++
    if(p.endsWith('/dashboard/summary'))return route.fulfill({json:{event_count:0,detection_count:0,open_cases:0}})
    if(p.endsWith('/detections'))return route.fulfill({json:{items:[],total:0}})
    if(p.endsWith('/ingest/live/sessions'))return route.fulfill({json:[]})
    if(p.endsWith('/cases/pending-approvals')||p.endsWith('/cases/responses/recent'))return route.fulfill({json:{items:[],total:0,waiting_for_me:0}})
    if(p.endsWith('/ready'))return route.fulfill({json:{status:'ready',database:true,redis:true}})
    return route.fulfill({status:503,json:{detail:'Offline fixture'}})
  })
  try{
    await page.goto('https://lab.invalid/#/overview')
    const recovery=page.locator('#runtime-recovery')
    await recovery.waitFor({timeout:5000})
    const status=recovery.getByRole('alert')
    assert.match(await status.innerText(),/could not display|görüntülenemedi/i)
    assert.doesNotMatch(await recovery.innerText(),/synthetic-only|TypeError|roles|null|qa@example/i)
    assert.equal(await page.locator('.sidebar').count(),0)
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true)
    assert.equal(await page.evaluate(()=>document.activeElement?.id),'runtime-recovery-title')
    await page.keyboard.press('Tab')
    const retry=recovery.getByRole('button')
    assert.equal(await retry.evaluate(e=>e===document.activeElement),true)
    fail=false
    await Promise.all([page.waitForNavigation(),page.keyboard.press('Enter')])
    await page.locator('.sidebar').waitFor({timeout:8000})
    assert.equal(await recovery.count(),0)
    assert.equal(writes,0)
    console.log('PASS',width,lang,'fallback and explicit recovery, no mutation calls')
  } finally {await context.close()}
}
;(async()=>{const b=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_EXECUTABLE||undefined});let failed=0;try{for(const width of [360,1366])for(const lang of ['en','tr'])try{await check(b,width,lang)}catch(e){failed++;console.error('FAIL',width,lang,e.message)}}finally{await b.close()}if(failed)process.exitCode=1})()
