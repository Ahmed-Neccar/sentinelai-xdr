/* Offline built Events export. Inspect inert CSV bytes only; never open a spreadsheet. */
const {chromium}=require('playwright-core');const assert=require('node:assert/strict');const path=require('node:path');const fs=require('node:fs/promises');const root=path.resolve('frontend/dist')
async function check(browser,lang){
 const c=await browser.newContext({viewport:{width:1366,height:800},reducedMotion:'reduce',acceptDownloads:true,serviceWorkers:'block'})
 const p=await c.newPage(),errors=[];p.on('pageerror',e=>errors.push(e.message));await p.addInitScript(lang=>localStorage.setItem('sentinel-language',lang),lang)
 const event={id:'00000000-0000-4000-8000-000000000003',event_time:'2026-12-28T12:00:00Z',event_type:'net.conn',severity:'informational',host_id:'＝1',attributes:{username:'\u2060=1',process_name:'ordinary "text"'}}
 await p.route('**/*',async r=>{
  const u=new URL(r.request().url());if(u.origin!=='https://lab.invalid')return r.abort();const k=u.pathname
  if(k==='/'||/^\/assets\/[\w.-]+$/.test(k))return r.fulfill({path:path.join(root,k==='/'?'index.html':k)})
  if(k.endsWith('/auth/refresh'))return r.fulfill({json:{access_token:'synthetic',user:{id:'qa',organization_id:'lab',email:'qa@example.invalid',full_name:'Fixture',roles:['analyst']}}})
  if(k.endsWith('/events'))return r.fulfill({json:{items:[event],total:1,page:1,page_size:100}})
  if(k.endsWith('/detections')||k.endsWith('/cases/pending-approvals'))return r.fulfill({json:{items:[],total:0,waiting_for_me:0}})
  return r.fulfill({status:503,json:{detail:'Offline fixture'}})
 })
 try{
  await p.goto('https://lab.invalid/#/events');const button=p.locator('.export-csv');await button.waitFor();await p.waitForFunction(()=>!document.querySelector('.export-csv').disabled)
  const download= p.waitForEvent('download');await button.click(); const result=await download;const bytes=await fs.readFile(await result.path(),'utf8');assert.ok(bytes.includes('"\'＝1"'));assert.ok(bytes.includes('"\'\u2060=1"'));assert.ok(bytes.includes('"ordinary ""text"""'));assert.deepEqual(errors,[]);console.log('PASS',lang,result.suggestedFilename(),'literal fullwidth/format prefixes, preserved quotes')
 }finally{await c.close()}
}
(async()=>{const b=await chromium.launch({headless:true,...(process.env.CHROMIUM_EXECUTABLE?{executablePath:process.env.CHROMIUM_EXECUTABLE}:{channel:'chrome'})});try{for(const lang of ['en','tr'])await check(b,lang)}finally{await b.close()}})().catch(e=>{console.error(e);process.exitCode=1})
