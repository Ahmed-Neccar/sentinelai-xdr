/* Run after frontend npm run build, from repository root, with playwright-core
 * and local Chromium (CHROMIUM_EXECUTABLE). All requests are intercepted; no live
 * API, provider, device or account. Each case uses a new cold browser context.
 * Unlike overview_cold_layout_browser.cjs this measures from navigation, without
 * resetting the observer at summary release. This is a lab check, not field CLS.
 * PROFILE=fast|delayed|gated, WIDTH, THEME, LANG_FIXTURE, MOTION are optional
 * filters. FIXTURE_DIST and OUTPUT can select an immutable build and JSON log.
 */
const { chromium } = require('playwright-core')
const path = require('node:path')
const fs = require('node:fs')
const root = path.resolve(process.env.FIXTURE_DIST || 'frontend/dist')
const wait = ms => new Promise(resolve => setTimeout(resolve, ms))
const identity = {id:'qa',organization_id:'lab',email:'lab@example.invalid',full_name:'Fixture',roles:['analyst']}

function sessionCLS(entries) {
  let max = 0, sum = 0, start = -Infinity, last = -Infinity
  for (const {t,v} of entries) {
    if (t-last >= 1000 || t-start >= 5000) { start=t; sum=0 }
    sum+=v; last=t; max=Math.max(max,sum)
  }
  return max
}

async function exercise(browser,width,theme,lang,motion,profile) {
  const c = await browser.newContext({
    viewport:{width,height:800}, reducedMotion:motion, serviceWorkers:'block',
    locale:lang==='tr'?'tr-TR':'en-US', timezoneId:'Europe/Istanbul'
  })
  const p = await c.newPage(), errors=[], blocked=[], writes=[], fontRequests=[]
  p.on('pageerror', e=>errors.push(e.message))
  let releaseFont
  const heldFont = new Promise(resolve=>{releaseFont=resolve})
  await p.addInitScript(({theme,lang})=>{
    localStorage.setItem('sentinel-theme',theme)
    localStorage.setItem('sentinel-language',lang)
    window.__shifts=[]; window.__milestones=[]
    const describe=n=>{
      if(n?.nodeType===3)n=n.parentElement
      return !n?'':n.nodeName+' '+(typeof n.className==='string'?n.className:'')+' '+(n.textContent||'').trim().slice(0,70)
    }
    new PerformanceObserver(list=>{
      for(const e of list.getEntries()) if(!e.hadRecentInput) window.__shifts.push({
        t:e.startTime,v:e.value,s:e.sources.map(s=>({node:describe(s.node),from:s.previousRect.toJSON(),to:s.currentRect.toJSON()}))
      })
    }).observe({type:'layout-shift',buffered:true})
    const seen=new Set()
    const probe=()=>{
      for(const [label,sel] of [['fallback','#boot-fallback'],['splash','.splash'],['shell','.shell'],['summaryLoading','.bento-content > .loading-lines'],['summary','.decision-summary'],['alarm','.alarm-strip']]) {
        if(!seen.has(label)&&document.querySelector(sel)){seen.add(label);window.__milestones.push({label,t:performance.now()})}
      }
    }
    new MutationObserver(probe).observe(document,{subtree:true,childList:true});probe()
    document.fonts.addEventListener('loadingdone',e=>window.__milestones.push({label:'fonts '+e.fontfaces.map(f=>f.family).join(', '),t:performance.now()}))
  },{theme,lang})
  await p.route('**/*',async r=>{
    const req=r.request(),u=new URL(req.url()),k=u.pathname
    if(u.origin!=='https://lab.invalid'){blocked.push(u.origin);return r.abort()}
    if(k==='/'||/^\/assets\/[\w.-]+$/.test(k)){
      if(k.endsWith('.woff2')){
        fontRequests.push(k)
        if(profile==='gated')await heldFont
        if(profile==='delayed')await wait(350)
      }
      return r.fulfill({path:path.join(root,k==='/'?'index.html':k),headers:{
        'cache-control':'no-store',
        'content-type':k.endsWith('.woff2')?'font/woff2':k.endsWith('.css')?'text/css':k.endsWith('.js')?'text/javascript':'text/html'
      }})
    }
    if(k.endsWith('/auth/refresh')){
      if(profile==='delayed')await wait(100)
      return r.fulfill({json:{access_token:'synthetic-only',user:identity}})
    }
    if(req.method()!=='GET'){writes.push(req.method()+' '+k);return r.fulfill({status:403,json:{detail:'Offline fixture'}})}
    if(k.endsWith('/dashboard/summary')){await wait(650);return r.fulfill({json:{event_count:1234,detection_count:23,open_cases:4}})}
    if(k.endsWith('/ingest/live/sessions'))return r.fulfill({json:[]})
    if(k.endsWith('/detections')){if(profile!=='fast')await wait(180);return r.fulfill({json:{items:[],total:0}})}
    if(k.endsWith('/cases/pending-approvals')||k.endsWith('/cases/responses/recent'))return r.fulfill({json:{items:[],total:0,waiting_for_me:0}})
    if(k.endsWith('/ready'))return r.fulfill({json:{status:'ready',database:true,redis:true}})
    return r.fulfill({status:503,json:{detail:'Offline fixture'}})
  })
  const controls=()=>p.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>{
    const geometry=sel=>[...document.querySelectorAll(sel)].filter(e=>e.getBoundingClientRect().width>0).map(e=>{
      const b=e.getBoundingClientRect(),parent=e.closest('.top-right,.display-options').getBoundingClientRect()
      return {name:e.getAttribute('aria-label')||e.textContent.trim().slice(0,50)||e.className,x:b.x-parent.x,y:b.y-parent.y,w:b.width,h:b.height}
    })
    resolve({toolbar:geometry('.top-right > button,.top-right > .alarm-anchor,.top-right > .avatar'),options:geometry('.display-options > *'),fontStatus:document.fonts.status})
  }))))
  try {
    await p.goto('https://lab.invalid/#/overview',{waitUntil:'domcontentloaded'})
    await p.locator('.bento-content > .loading-lines').waitFor({timeout:12000})
    let before,after
    if(profile==='gated'){
      before=await controls()
      releaseFont()
      await p.evaluate(()=>document.fonts.ready)
      after=await controls()
    }
    await p.getByRole('heading',{name:lang==='tr'?'Yönetici özeti':'Executive summary'}).waitFor({timeout:12000})
    await p.evaluate(()=>document.fonts.ready)
    await p.waitForTimeout(750)
    const result=await p.evaluate(()=>({
      entries:window.__shifts,milestones:window.__milestones,
      fonts:document.fonts.status,width:document.documentElement.scrollWidth,
      actualTheme:document.documentElement.dataset.theme,actualLang:document.documentElement.lang,
      footer:document.querySelector('footer').getBoundingClientRect().top,viewport:innerWidth,
      summary:document.querySelector('.decision-summary').innerText
    }))
    const maxSession=sessionCLS(result.entries)
    // Compare physical control position before/after withheld fonts resolve.
    // Four-pixel variation is allowed for type metrics; a row switch is not.
    const swaps=[]
    if(before&&after&&width<=540){
      for(const key of ['toolbar','options']){
        for(let i=0;i<before[key].length;i++){
          const a=before[key][i],b=after[key][i]
          if(!b||Math.abs(a.x-b.x)>4||Math.abs(a.y-b.y)>4)swaps.push({key,before:a,after:b})
        }
      }
    }
    // Actual keyboard order after the measured load (no input during CLS).
    const toolbar = p.locator('.top-right')
    const search = toolbar.locator('button[aria-haspopup="dialog"]')
    const help = toolbar.getByRole('button',{name:lang==='tr'?'Yardım':'Help',exact:true})
    const alarm = toolbar.locator('.alarm-trigger')
    const settings = toolbar.locator('button').filter({has: p.locator('svg.lucide-settings')})
    await search.focus(); await p.keyboard.press('Tab')
    const helpFocus=await help.evaluate(e=>e===document.activeElement)
    await p.keyboard.press('Tab')
    const alarmFocus=await alarm.evaluate(e=>e===document.activeElement)
    await p.keyboard.press('Tab')
    const settingsFocus=await settings.evaluate(e=>e===document.activeElement)
    const visible=await p.evaluate(()=>{
      const els=[...document.querySelectorAll('.top-right > button,.top-right > .alarm-anchor,.top-right > .avatar,.display-options > *')]
      return els.every(e=>{const b=e.getBoundingClientRect();return b.width>0&&b.left>=-1&&b.right<=innerWidth+1})
    })
    const pass=maxSession<=.1&&result.width<=width+1&&result.actualTheme===theme&&result.actualLang===lang&&
      result.milestones.some(x=>x.label==='summaryLoading')&&result.milestones.some(x=>x.label==='summary')&&
      fontRequests.length>0&&result.fonts==='loaded'&&(!before||before.fontStatus==='loading')&&swaps.length===0&&
      !errors.length&&!writes.length&&!blocked.length&&helpFocus&&alarmFocus&&settingsFocus&&visible
    return {pass,width,theme,lang,motion,profile,maxSession,...result,swaps,before,after,fontRequests,errors,blocked,writes,helpFocus,alarmFocus,settingsFocus,visible}
  }finally{releaseFont();await c.close()}
}

;(async()=>{
  const b=await chromium.launch({headless:true,...(process.env.CHROMIUM_EXECUTABLE?{executablePath:process.env.CHROMIUM_EXECUTABLE}:{channel:'chrome'}),args:['--disable-dev-shm-usage']})
  const results=[]; let failures=0
  try{
    for(const width of (process.env.WIDTH?[+process.env.WIDTH]:[320,360,1366]))
    for(const theme of (process.env.THEME?[process.env.THEME]:['dark','light','contrast']))
    for(const lang of (process.env.LANG_FIXTURE?[process.env.LANG_FIXTURE]:['tr','en']))
    for(const profile of (process.env.PROFILE?[process.env.PROFILE]:['fast','delayed','gated'])){
      try{
        const x=await exercise(b,width,theme,lang,process.env.MOTION||'reduce',profile)
        results.push(x);if(!x.pass)failures++
        console.log(x.pass?'PASS':'FAIL',width,theme,lang,profile,x.maxSession.toFixed(5),
          'swaps',x.swaps.length,'keyboard',x.helpFocus&&x.alarmFocus&&x.settingsFocus,'visible',x.visible)
      }catch(e){failures++;console.error('ERROR',width,theme,lang,profile,e.message)}
      if(process.env.OUTPUT)fs.writeFileSync(process.env.OUTPUT,JSON.stringify(results,null,2))
    }
  }finally{await b.close()}
  console.log('Cases:',results.length,'failed:',failures)
  if(failures)process.exitCode=1
})().catch(e=>{console.error(e);process.exitCode=1})
