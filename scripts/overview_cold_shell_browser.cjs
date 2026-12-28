/* Run after frontend npm run build, from repository root, with playwright-core
 * and local Chromium (CHROMIUM_EXECUTABLE). All requests are intercepted; no live
 * API, provider, device or account. Each case uses a new cold browser context.
 * Unlike overview_cold_layout_browser.cjs this measures from navigation, without
 * resetting the observer at summary release. This is a lab check, not field CLS.
 * PROFILE=fast|delayed|gated, WIDTH, THEME, LANG_FIXTURE, MOTION are optional
 * filters. SCENARIO=standard|long-alarm|alarm|failure|zero selects the fixture.
 * Nonstandard scenarios default to 320/360px and gated fonts.
 * FIXTURE_DIST and OUTPUT can select an immutable build and JSON log.
 */
const { chromium } = require('playwright-core')
const path = require('node:path')
const fs = require('node:fs')
const root = path.resolve(process.env.FIXTURE_DIST || 'frontend/dist')
const wait = ms => new Promise(resolve => setTimeout(resolve, ms))
const scenario = process.env.SCENARIO || 'standard'
if(!['standard','long-alarm','alarm','failure','zero'].includes(scenario))throw Error('Unknown SCENARIO')
const alarmTitle = lang => {
  const title = lang==='tr'
    ? 'Sentetik iş istasyonunda yüksek öncelikli alarm: çevrimdışı inceleme için oturum açma örneği, bağlamsal olay açıklaması, kaynak ve zaman bilgisi, analist tarafından doğrulanacak ek kayıtlar ve olayın tüm açıklaması korunur'
    : 'High-priority alert on a synthetic workstation: offline investigation sample, sign-in context, source and timeline information, related observations for analyst review, and the complete description of the observed event'
  return scenario==='long-alarm'?title:lang==='tr'?'Sentetik yüksek öncelikli alarm':'Synthetic high-priority alert'
}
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
  let releaseAlarm
  const heldAlarm = new Promise(resolve=>{releaseAlarm=resolve})
  const hasAlarm = ['alarm','long-alarm'].includes(scenario)
  const title = hasAlarm?alarmTitle(lang):''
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
    if(k.endsWith('/dashboard/summary')){
      await wait(650)
      if(scenario==='failure')return r.fulfill({status:503,json:{detail:'Offline fixture'}})
      return r.fulfill({json:scenario==='zero'?{event_count:0,detection_count:0,open_cases:0}:{event_count:1234,detection_count:hasAlarm?1:23,open_cases:4}})
    }
    if(k.endsWith('/ingest/live/sessions'))return r.fulfill({json:[]})
    if(k.endsWith('/detections')){
      if(profile!=='fast')await wait(180)
      if(hasAlarm)await heldAlarm
      if(scenario==='failure')return r.fulfill({status:503,json:{detail:'Offline fixture'}})
      return r.fulfill({json:hasAlarm?{items:[{id:'synthetic-priority-alert',title,severity:'high',created_at:'2026-12-28T12:00:00Z'}],total:1}:{items:[],total:0}})
    }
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
  const alarmGeometry=()=>p.evaluate(()=>({
    pending:document.querySelector('.alarm-distribution small')?.textContent,
    legend:document.querySelectorAll('.alarm-legend > span').length,
    counts:[...document.querySelectorAll('.alarm-legend > span > b')].map(e=>e.textContent),
    focus:document.querySelector('.alarm-focus')?.textContent,
    boxes:Object.fromEntries(['.alarm-strip','.alarm-track','.alarm-focus','.bento-content > .loading-lines'].map(sel=>{
      const r=document.querySelector(sel)?.getBoundingClientRect()
      return [sel,r?{x:r.x,y:r.y,width:r.width,height:r.height}:null]
    }))
  }))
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
    let preAlarm,postAlarm
    if(hasAlarm){
      // Let the actual shell and fonts paint while the synthetic alarm GET is held.
      // The observer keeps all entries, including the font transition and API arrival.
      await p.evaluate(()=>document.fonts.ready)
      await controls()
      preAlarm=await alarmGeometry()
      releaseAlarm()
      await p.locator('.alarm-focus').getByRole('button',{name:title}).waitFor({timeout:10000})
      await controls()
      postAlarm=await alarmGeometry()
    }
    await p.getByRole('heading',{name:lang==='tr'?'Yönetici özeti':'Executive summary'}).waitFor({timeout:12000})
    await p.evaluate(()=>document.fonts.ready)
    await p.waitForTimeout(750)
    const finalAlarm=scenario!=='standard'?await alarmGeometry():null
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
    let evidence=null
    if(hasAlarm){
      const button=p.locator('.alarm-focus').getByRole('button',{name:title})
      await button.focus()
      await p.keyboard.press('Shift+Tab')
      await p.keyboard.press('Tab')
      await button.evaluate(el=>el.scrollIntoView({block:'center',behavior:'instant'}))
      evidence=await button.evaluate((el,title)=>{
        const span=el.querySelector('span'), range=document.createRange()
        range.selectNodeContents(span)
        const rects=[...range.getClientRects()],b=el.getBoundingClientRect(),style=getComputedStyle(span)
        const fullText=span.textContent.endsWith(title)
        const unclipped=rects.length>0&&rects.every(r=>r.left>=b.left-1&&r.right<=b.right+1&&r.top>=b.top-1&&r.bottom<=b.bottom+1
          &&r.left>=0&&r.right<=innerWidth&&r.top>=0&&r.bottom<=innerHeight)
          &&el.scrollHeight<=el.clientHeight+1&&style.visibility==='visible'&&style.display!=='none'
          &&style.webkitLineClamp==='none'&&span.scrollHeight<=span.clientHeight+1
        return {titleLength:title.length,fullText,unclipped,lines:rects.length,focused:document.activeElement===el,accessibleName:el.innerText}
      },title)
    }
    const honest = scenario==='failure'?(lang==='tr'?result.summary.includes('Güncel özet alınamadı'):result.summary.includes('Current summary unavailable'))
      &&finalAlarm.pending===(lang==='tr'?'Akış kesildi':'Feed unavailable')&&finalAlarm.legend===0&&finalAlarm.focus.endsWith('—')
      :scenario==='zero'?result.summary.includes('· 0 /')&&result.summary.includes('· 0\n')
      &&finalAlarm.legend===5&&finalAlarm.counts.every(n=>n==='0')
      &&finalAlarm.focus.includes(lang==='tr'?'Kritik veya yüksek alarm yok.':'No critical or high alerts.'):true
    // The strip's priority section and track must not move when counts arrive.
    // Include the actual downstream movement in the log, even when off-screen.
    const displacement=hasAlarm?Object.fromEntries(['.alarm-track','.alarm-focus','.bento-content > .loading-lines'].map(sel=>[
      sel,preAlarm.boxes[sel]&&postAlarm.boxes[sel]?postAlarm.boxes[sel].y-preAlarm.boxes[sel].y:null
    ])):null
    const alarmPass=!hasAlarm||preAlarm?.legend===0&&preAlarm.focus.endsWith('—')&&postAlarm?.legend===5
      &&postAlarm.counts.filter(n=>n==='1').length===1&&postAlarm.counts.filter(n=>n==='0').length===4
      &&evidence.fullText&&evidence.unclipped&&evidence.focused
      &&Math.abs(displacement['.alarm-track'])<=4&&Math.abs(displacement['.alarm-focus'])<=4
    const pass=honest&&alarmPass&&maxSession<=.1&&result.width<=width+1&&result.actualTheme===theme&&result.actualLang===lang&&
      result.milestones.some(x=>x.label==='summaryLoading')&&result.milestones.some(x=>x.label==='summary')&&
      fontRequests.length>0&&result.fonts==='loaded'&&(!before||before.fontStatus==='loading')&&swaps.length===0&&
      !errors.length&&!writes.length&&!blocked.length&&helpFocus&&alarmFocus&&settingsFocus&&visible
    return {pass,scenario,width,theme,lang,motion,profile,maxSession,preAlarm,postAlarm,finalAlarm,displacement,evidence,honest,alarmPass,...result,swaps,before,after,fontRequests,errors,blocked,writes,helpFocus,alarmFocus,settingsFocus,visible}
  }finally{releaseAlarm();releaseFont();await c.close()}
}

;(async()=>{
  const b=await chromium.launch({headless:true,...(process.env.CHROMIUM_EXECUTABLE?{executablePath:process.env.CHROMIUM_EXECUTABLE}:{channel:'chrome'}),args:['--disable-dev-shm-usage']})
  const results=[]; let failures=0
  try{
    for(const width of (process.env.WIDTH?[+process.env.WIDTH]:(scenario==='standard'?[320,360,1366]:[320,360])))
    for(const theme of (process.env.THEME?[process.env.THEME]:['dark','light','contrast']))
    for(const lang of (process.env.LANG_FIXTURE?[process.env.LANG_FIXTURE]:['tr','en']))
    for(const profile of (process.env.PROFILE?[process.env.PROFILE]:(scenario==='standard'?['fast','delayed','gated']:['gated']))){
      try{
        const x=await exercise(b,width,theme,lang,process.env.MOTION||'reduce',profile)
        results.push(x);if(!x.pass)failures++
        console.log(x.pass?'PASS':'FAIL',width,theme,lang,profile,x.maxSession.toFixed(5),
          'swaps',x.swaps.length,'keyboard',x.helpFocus&&x.alarmFocus&&x.settingsFocus,'visible',x.visible,'evidence',x.alarmPass,'honest',x.honest)
      }catch(e){failures++;console.error('ERROR',width,theme,lang,profile,e.message)}
      if(process.env.OUTPUT)fs.writeFileSync(process.env.OUTPUT,JSON.stringify(results,null,2))
    }
  }finally{await b.close()}
  console.log('Cases:',results.length,'failed:',failures)
  if(failures)process.exitCode=1
})().catch(e=>{console.error(e);process.exitCode=1})
