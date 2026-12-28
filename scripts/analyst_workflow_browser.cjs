/* Actual built React analyst navigation, synthetic read-only API interception.
 * Run after frontend npm run build with playwright-core and CHROMIUM_EXECUTABLE.
 * PROFILE=mobile|zoom-equivalent|baseline: 320 CSS px, 320 CSS px @ DPR 2
 * (640 physical px / 200% reflow equivalent, NOT native browser UI zoom), 640 CSS px.
 * SCENARIO=ready|empty|error|feed-empty|feed-error; defaults ready,empty,error.
 * All assertions use keyboard/visible DOM/ARIA; no product writes or live network.
 */
const {chromium}=require('playwright-core')
const assert=require('node:assert/strict')
const path=require('node:path')
const fs=require('node:fs')
const root=path.resolve(process.env.FIXTURE_DIST||'frontend/dist')
const id='00000000-0000-4000-8000-000000000101'
const caseId='00000000-0000-4000-8000-000000000102'
const eventId='00000000-0000-4000-8000-000000000103'
const when='2026-12-28T12:00:00Z'
const user={id:'offline-analyst',organization_id:'offline-lab',email:'analyst@example.invalid',full_name:'Fixture',roles:['analyst']}
function barrier(){let release;const promise=new Promise(r=>release=r);return {release,promise}}
async function check(browser,lang,theme,profile,scenario,motion){
 const width=profile==='baseline'?640:320,dpr=profile==='zoom-equivalent'?2:1
 const c=await browser.newContext({viewport:{width,height:800},deviceScaleFactor:dpr,reducedMotion:motion,serviceWorkers:'block',locale:lang==='tr'?'tr-TR':'en-US'})
 const p=await c.newPage(),pageErrors=[],external=[],writes=[],reads=[],checks=[],tr=lang==='tr'
 p.setDefaultTimeout(7000);p.on('pageerror',e=>pageErrors.push(e.message))
 const focus=loc=>loc.evaluate(e=>e===document.activeElement)
 const v=(en,turkish)=>tr?turkish:en
 const title=v('Synthetic failed sign-in alert','Sentetik başarısız oturum alarmı')
 const caseTitle=v('Synthetic analyst investigation','Sentetik analist incelemesi')
 const finding={id,title,severity:'high',status:'open',created_at:when,detector_kind:'rule',rule_id:'synthetic-rule',rule_version:1,summary:v('Synthetic evidence only.','Yalnız sentetik kanıt.')}
 const event={id:eventId,event_type:'auth.failure',event_time:when,host_id:'fixture-host',attributes:{username:'synthetic-user',outcome:'failure'}}
 const evidence=scenario==='empty'?[]:[event]
 const caseRow={id:caseId,title:caseTitle,status:'new',priority:'p2',severity:'high',updated_at:when,created_at:when,correlation_reason:v('Linked synthetic finding','Bağlı sentetik bulgu'),assigned_to:null}
 const detail={...finding,linked_events:evidence.map(e=>e.id),evidence_events:evidence,evidence:scenario==='empty'?{}:{count:1},related_cases:[caseRow],mitre:[]}
 const caseDetail={...caseRow,detections:[{...finding,evidence:detail.evidence,events:evidence}],comments:[],history:[],response_simulations:[],response_recommendation:{enforcing_sensors:[]}}
 const alarmGate=barrier(),findingGate=barrier(),caseGate=barrier()
 let caseRequests=0
 const record=(name,pass,detail='')=>{checks.push({name,pass:!!pass,detail});return !!pass}
 async function tabTo(target,limit=100){
   await target.waitFor({state:'visible'})
   for(let i=0;i<limit;i++){if(await focus(target))return i;await p.keyboard.press('Tab')}
   throw Error('keyboard target not reachable: '+await target.innerText())
 }
 const active=()=>p.evaluate(()=>{const e=document.activeElement;return {tag:e?.tagName||'',text:e?.innerText?.trim().slice(0,80)||'',aria:e?.getAttribute('aria-label'),inDrawer:!!e?.closest('.drawer')}})
 const closeName=v('Close','Kapat')
 const close=dlg=>dlg.getByRole('button',{name:closeName,exact:true})
 async function geometry(name,dlg){
   const g=await dlg.evaluate(el=>({viewport:innerWidth,dpr:devicePixelRatio,scroll:document.documentElement.scrollWidth,panel:el.clientWidth,panelScroll:el.scrollWidth,body:el.querySelector('.drawer-body').clientWidth,bodyScroll:el.querySelector('.drawer-body').scrollWidth,animation:getComputedStyle(el).animationName}))
   record(name+' reflow',g.scroll<=g.viewport+1&&g.panelScroll<=g.panel+1&&g.bodyScroll<=g.body+1,JSON.stringify(g))
   if(motion==='reduce')record(name+' reduced motion',g.animation==='none',g.animation)
 }
 await p.addInitScript(({theme,lang})=>{localStorage.setItem('sentinel-theme',theme);localStorage.setItem('sentinel-language',lang)},{theme,lang})
 await p.route('**/*',async r=>{
   const req=r.request(),u=new URL(req.url()),k=u.pathname
   if(u.origin!=='https://lab.invalid'){external.push(u.origin);return r.abort()}
   if(k==='/'||/^\/assets\/[\w.-]+$/.test(k))return r.fulfill({path:path.join(root,k==='/'?'index.html':k),headers:{'cache-control':'no-store','content-type':k.endsWith('.woff2')?'font/woff2':k.endsWith('.css')?'text/css':k.endsWith('.js')?'text/javascript':'text/html'}})
   if(k.endsWith('/auth/refresh'))return r.fulfill({json:{access_token:'synthetic-only',user}})
   if(req.method()!=='GET'){writes.push(req.method()+' '+k);return r.fulfill({status:403,json:{detail:'Offline read-only fixture'}})}
   reads.push(k)
   if(k.endsWith('/dashboard/summary'))return r.fulfill({json:{event_count:scenario==='feed-empty'?0:1,detection_count:scenario==='feed-empty'?0:1,open_cases:scenario==='feed-empty'?0:1}})
   if(k.endsWith('/detections')){
     await alarmGate.promise
     if(scenario==='feed-error')return r.fulfill({status:503,json:{detail:'Offline feed unavailable'}})
     return r.fulfill({json:scenario==='feed-empty'?{items:[],total:0}:{items:[finding],total:1}})
   }
   if(k.endsWith('/detections/'+id)){await findingGate.promise;return scenario==='error'?r.fulfill({status:503,json:{detail:v('Synthetic evidence unavailable','Sentetik kanıt alınamadı')}}):r.fulfill({json:detail})}
   if(k.endsWith('/cases/assignees'))return r.fulfill({json:[]})
   if(k.endsWith('/cases/'+caseId)){caseRequests++;await caseGate.promise;return scenario==='error'&&caseRequests===1?r.fulfill({status:503,json:{detail:'Synthetic case unavailable'}}):r.fulfill({json:caseDetail})}
   if(k.endsWith('/cases'))return r.fulfill({json:scenario==='feed-empty'?{items:[],total:0}:{items:[caseRow],total:1}})
   if(k.endsWith('/cases/pending-approvals')||k.endsWith('/cases/responses/recent'))return r.fulfill({json:{items:[],total:0,waiting_for_me:0}})
   if(k.endsWith('/ingest/live/sessions'))return r.fulfill({json:[]})
   if(k.endsWith('/ready'))return r.fulfill({json:{status:'ready',database:true,redis:true}})
   return r.fulfill({status:503,json:{detail:'Offline fixture: unsupported request'}})
 })
 try{
   await p.goto('https://lab.invalid/#/overview',{waitUntil:'domcontentloaded'})
   const strip=p.getByRole('region',{name:v('Alert overview','Alarm özeti')})
   await strip.waitFor();const freshness=strip.locator('.alarm-distribution small')
   record('alarm pending',await freshness.innerText()===v('Connecting…','Bağlanıyor…'))
   record('pending no fake counts',await strip.locator('.alarm-legend > span').count()===0)
   alarmGate.release()
   await p.getByRole('heading',{name:v('Executive summary','Yönetici özeti')}).waitFor()
   if(scenario.startsWith('feed-')){
     const status=v(scenario==='feed-error'?'Feed unavailable':'Checked',scenario==='feed-error'?'Akış kesildi':'Son kontrol')
     await p.waitForFunction(({status})=>document.querySelector('.alarm-distribution small')?.textContent.includes(status),{status})
     record('feed no fabricated control',await strip.locator('.alarm-focus button').count()===0)
     record('feed empty/error distinction',scenario==='feed-error'?await strip.locator('.alarm-legend > span').count()===0:await strip.locator('.alarm-legend > span > b').allTextContents().then(x=>x.length===5&&x.every(n=>n==='0')))
   }else{
     const alarm=strip.getByRole('button',{name:title})
     const tabs=await tabTo(alarm);record('alarm actual Tab reachable',await focus(alarm),String(tabs))
     await p.keyboard.press('Enter')
     const findingDialog=p.getByRole('dialog',{name:title})
     await findingDialog.waitFor()
     record('finding initial focus',await focus(close(findingDialog)))
     record('finding dialog modality/name',await findingDialog.getAttribute('aria-modal')==='true'&&await findingDialog.getByRole('heading',{name:title,exact:true}).count()===1)
     record('finding loading status',await findingDialog.getByRole('status').innerText()===v('Loading…','Yükleniyor…'))
     record('no fabricated evidence on loading',await findingDialog.getByRole('tablist').count()===0)
     findingGate.release()
     if(scenario==='error'){
       await findingDialog.getByRole('alert').waitFor()
       record('finding error without fake evidence',await findingDialog.getByRole('tablist').count()===0)
     }else{
       const tablist=findingDialog.getByRole('tablist',{name:v('Finding sections','Bulgu bölümleri')})
       await tablist.waitFor()
       const summary=tablist.getByRole('tab').first()
       await p.keyboard.press('Tab');record('summary tab keyboard focus',await focus(summary))
       await p.keyboard.press('ArrowRight')
       const timeline=tablist.getByRole('tab',{name:v('Forensic timeline','Adli zaman çizelgesi')})
       await p.waitForFunction(()=>document.activeElement?.getAttribute('role')==='tab'&&document.activeElement?.getAttribute('aria-selected')==='true')
       record('timeline arrow selection',await focus(timeline)&&await timeline.getAttribute('aria-selected')==='true')
       const panel=findingDialog.getByRole('tabpanel')
       record('timeline exact evidence/empty',scenario==='empty'?await panel.getByRole('status').innerText()===v('No events are linked to this finding.','Bu bulguya bağlı olay yok.'):await panel.innerText().then(x=>x.includes(v('Failed sign-in','Başarısız oturum açma'))&&x.includes('fixture-host')))
       await p.keyboard.press('End')
       await tablist.getByRole('tab').last().evaluate(e=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))))
       await p.keyboard.press('ArrowLeft')
       const feedback=tablist.getByRole('tab',{name:v('Feedback','Geri bildirim')})
       await feedback.waitFor()
       const linked=findingDialog.getByLabel(v('Linked case','Bağlı vaka'))
       await linked.waitFor()
       record('exact linked case identity',await linked.inputValue()===caseId&&await linked.locator('option:checked').innerText().then(x=>x.includes(caseTitle)))
     }
     await geometry('finding',findingDialog)
     await p.keyboard.press('Escape');await findingDialog.waitFor({state:'hidden'})
     record('finding Escape returns alarm focus',await focus(alarm),JSON.stringify(await active()))
   }
   // Current supported journey continues via the existing overview workflow (no fake deep link).
   const track=p.getByRole('button',{name:v('3. Track cases','3. Vakaları takip et'),exact:true})
   await tabTo(track);await p.keyboard.press('Enter')
   await p.waitForURL('**/#/cases')
   if(scenario==='feed-empty'){
     await p.locator('.data-panel').waitFor()
     await p.waitForFunction(()=>!document.querySelector('.loading-lines'))
     record('empty case list no fabricated row',await p.locator('[data-case-trigger]').count()===0)
   }else{
     const caseButton=p.locator('[data-case-trigger]').filter({hasText:caseTitle})
     await tabTo(caseButton);await p.keyboard.press('Enter')
     const dialog=p.getByRole('dialog',{name:caseTitle})
     await dialog.waitFor()
     record('case initial focus',await focus(close(dialog)))
     record('case dialog modality/name',await dialog.getAttribute('aria-modal')==='true'&&await dialog.getByRole('heading',{name:caseTitle,exact:true}).count()===1)
     record('case loading status',await dialog.getByRole('status').innerText()===v('Loading case evidence…','Vaka kanıtı yükleniyor…'))
     record('loading no case controls',await dialog.locator('.case-controls').count()===0)
     await p.keyboard.press('Shift+Tab')
     record('loading trap',await focus(close(dialog)),JSON.stringify(await active()))
     caseGate.release()
     if(scenario==='error'){
       const err=dialog.getByRole('alert');await err.waitFor()
       record('case failure no case controls',await dialog.locator('.case-controls').count()===0)
       const refresh=err.getByRole('button',{name:v('Refresh','Yenile')})
       await tabTo(refresh);await p.keyboard.press('Enter')
     }
     await dialog.locator('.case-controls').waitFor()
     record('linked case ready',await dialog.getByRole('heading',{name:v('Evidence summary','Kanıt özeti')}).count()===1&&caseRequests===(scenario==='error'?2:1))
     if(scenario==='empty')record('case empty evidence truthful',await dialog.getByText(v('Insufficient evidence for an event summary.','Olay özeti için yeterli kanıt yok.'),{exact:true}).count()===1)
     else record('case matching source',await dialog.getByRole('button',{name:v('Source','Kaynak')+' 1 · '+eventId}).count()===1)
     await geometry('case',dialog)
     // The last native control is the CLOSED AI details summary. No open/submit
     // is needed: this verifies both directions of dialog keyboard containment.
     const last=dialog.locator('details > summary').filter({hasText:v('Open AI analysis','YZ analizini aç')})
     await last.waitFor()
     record('AI remains closed',await last.evaluate(e=>!e.parentElement.open))
     // Focus close using actual keyboard traversal (the loading phase kept it there).
     if(!await focus(close(dialog)))await tabTo(close(dialog))
     await p.keyboard.press('Shift+Tab')
     const backward=await active()
     record('case backward wrap to visible summary',await focus(last),JSON.stringify(backward))
     // Independently exercise forward wrap from the last reachable native control,
     // even when the preceding backwards attempt failed on the original code.
     await tabTo(last)
     record('last summary visibly focused',await last.evaluate(el=>{const css=getComputedStyle(el),r=el.getBoundingClientRect();return document.activeElement===el&&css.outlineStyle!=='none'&&parseFloat(css.outlineWidth)>0&&r.top>=-1&&r.bottom<=innerHeight+1}))
     await p.keyboard.press('Tab')
     const forward=await active()
     record('case forward wrap to close',await focus(close(dialog)),JSON.stringify(forward))
     // A failed old trap might have landed outside; return to the dialog for Escape.
     if(!forward.inDrawer)await close(dialog).focus()
     await p.keyboard.press('Escape');await dialog.waitFor({state:'hidden'})
     record('case Escape returns row focus',await focus(caseButton),JSON.stringify(await active()))
   }
   record('offline no writes/errors/outside origins',!writes.length&&!pageErrors.length&&!external.length,JSON.stringify({writes,pageErrors,external}))
 }catch(e){record('flow exception',false,e.message.split('\n').slice(0,5).join('\n'))}
 finally{alarmGate.release();findingGate.release();caseGate.release();await c.close()}
 return {lang,theme,profile,scenario,motion,width,dpr,checks,reads,pass:checks.every(x=>x.pass)}
}
;(async()=>{
 const b=await chromium.launch({headless:true,...(process.env.CHROMIUM_EXECUTABLE?{executablePath:process.env.CHROMIUM_EXECUTABLE}:{channel:'chrome'}),args:['--disable-dev-shm-usage']})
 const results=[]
 try{
   for(const profile of (process.env.PROFILE?[process.env.PROFILE]:['mobile','zoom-equivalent','baseline']))
   for(const lang of (process.env.LANG_FIXTURE?[process.env.LANG_FIXTURE]:['tr','en']))
   for(const theme of (process.env.THEME?[process.env.THEME]:['dark','light','contrast']))
   for(const scenario of (process.env.SCENARIO?[process.env.SCENARIO]:['ready','empty','error'])){
     const x=await check(b,lang,theme,profile,scenario,process.env.MOTION||'reduce')
     results.push(x);console.log(x.pass?'PASS':'FAIL',profile,lang,theme,scenario,x.checks.filter(c=>!c.pass))
     if(process.env.OUTPUT)fs.writeFileSync(process.env.OUTPUT,JSON.stringify(results,null,2))
   }
 }finally{await b.close()}
 console.log('Cases:',results.length,'failed:',results.filter(x=>!x.pass).length)
 if(results.some(x=>!x.pass))process.exitCode=1
})().catch(e=>{console.error(e);process.exitCode=1})
