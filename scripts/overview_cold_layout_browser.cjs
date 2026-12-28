/* From repository root after frontend build, playwright-core and Chromium required. Synthetic offline lab: summary-release layout shift only after fonts and shell settle; no field CLS claim. */
const {chromium}=require('playwright-core');const path=require('node:path')
const root=path.resolve('frontend/dist')
const assert=require('node:assert/strict')
async function test(b,width,theme,lang){
 const c=await b.newContext({viewport:{width,height:800},reducedMotion:'reduce',serviceWorkers:'block'})
 const p=await c.newPage();const errors=[];p.on('pageerror',e=>errors.push(e.message))
 let release;const hold=new Promise(resolve=>{release=resolve})
 await p.addInitScript(({theme,lang})=>{
  localStorage.setItem('sentinel-theme',theme);localStorage.setItem('sentinel-language',lang);
  window.__shifts=[];new PerformanceObserver(l=>{for(const e of l.getEntries())if(!e.hadRecentInput)window.__shifts.push({t:e.startTime,v:e.value,s:e.sources.map(s=>({node:s.node?.nodeName+' '+(s.node?.className||''),from:s.previousRect.toJSON(),to:s.currentRect.toJSON()}))})}).observe({type:'layout-shift',buffered:true})
 },{theme,lang})
 await p.route('**/*',async r=>{
  const u=new URL(r.request().url());if(u.origin!=='https://lab.invalid')return r.abort()
  const k=u.pathname
  if(k==='/'||/^\/assets\/[\w.-]+$/.test(k))return r.fulfill({path:path.join(root,k==='/'?'index.html':k)})
  if(k.endsWith('/auth/refresh'))return r.fulfill({json:{access_token:'synthetic',user:{id:'qa',organization_id:'lab',email:'lab@example.invalid',full_name:'Fixture',roles:['analyst']}}})
  if(k.endsWith('/dashboard/summary')){await hold;return r.fulfill({json:{event_count:1234,detection_count:23,open_cases:4}})}
  if(k.endsWith('/ingest/live/sessions'))return r.fulfill({json:[]})
  if(k.endsWith('/detections')||k.endsWith('/cases/pending-approvals')||k.endsWith('/cases/responses/recent'))return r.fulfill({json:{items:[],total:0,waiting_for_me:0}})
  if(k.endsWith('/ready'))return r.fulfill({json:{status:'ready',database:true,redis:true}})
  return r.fulfill({status:503,json:{detail:'Offline fixture'}})
 })
 try{
  await p.goto('https://lab.invalid/#/overview');await p.locator('.bento-content > .loading-lines').waitFor({timeout:10000});await p.evaluate(()=>document.fonts.ready);await p.waitForTimeout(400);
  const initial=await p.evaluate(()=>({footer:document.querySelector('footer').getBoundingClientRect().top,viewport:innerHeight}));
  await p.evaluate(()=>{window.__shifts=[]});release();await p.getByRole('heading',{name:lang==='tr'?'Yönetici özeti':'Executive summary'}).waitFor({timeout:10000});
  await p.waitForTimeout(450);const e=await p.evaluate(()=>window.__shifts);let max=0,sum=0,start=-Infinity,last=-Infinity;for(const x of e){if(x.t-last>1000||x.t-start>5000){start=x.t;sum=0}sum+=x.v;last=x.t;max=Math.max(max,sum)};const total=e.reduce((a,x)=>a+x.v,0);assert.deepEqual(errors,[]);return {width,theme,lang,initial,maxSession:max,total,entries:e}
 }finally{await c.close()}
}
(async()=>{const b=await chromium.launch({headless:true,...(process.env.CHROMIUM_EXECUTABLE?{executablePath:process.env.CHROMIUM_EXECUTABLE}:{channel:'chrome'})});let fails=0;try{for(const width of [320,360,1366])for(const theme of ['dark','light','contrast'])for(const lang of ['en','tr']){const x=await test(b,width,theme,lang);const pass=x.maxSession<=(width<=540?0.02:0.1)&&(width>540||x.initial.footer>=x.initial.viewport-1);fails+=pass?0:1;console.log(pass?'PASS':'FAIL',JSON.stringify(x))}}finally{await b.close()}if(fails)process.exitCode=1})().catch(e=>{console.error(e);process.exitCode=1})
