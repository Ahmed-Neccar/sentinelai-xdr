// Run after the frontend build. All requests are intercepted.
const {chromium}=require('playwright-core')
const assert=require('node:assert/strict')
const path=require('node:path')

async function check(browser,lang,width) {
  const page=await browser.newPage({viewport:{width,height:850},reducedMotion:'reduce',serviceWorkers:'block'})
  page.setDefaultTimeout(6000)
  const channels=[]
  const errors=[]
  page.on('pageerror',e=>errors.push(e.message))
  page.on('dialog',d=>d.accept())
  await page.route('**/*',route=>{
    const req=route.request()
    const url=new URL(req.url())
    if(url.origin!=='https://lab.invalid')return route.abort()
    const p=url.pathname
    if(p==='/'||/^\/assets\/[\w.-]+$/.test(p))
      return route.fulfill({path:path.join('frontend/dist',p==='/'?'index.html':p)})
    const reply=json=>route.fulfill({json})
    if(p.endsWith('/auth/refresh'))return reply({access_token:'test',user:{id:'qa',roles:['administrator'],email:'qa@example.invalid'}})
    if(p.endsWith('/notification-channels')){
      if(req.method()==='POST'){
        const {kind,name,target}=req.postDataJSON()
        const id=String(channels.length+1)
        if(kind==='email' && !target.api_key)errors.push('missing credential')
        channels.push({id,name,kind,enabled:true,min_severity:'high',pending:0,failed:0,sent:99})
        return reply({id})
      }
      return reply(channels)
    }
    const match=p.match(/notification-channels\/(\d+)\/(test|tests\/receipt-\d+)$/)
    if(match)return reply({channel_id:match[1],delivery_id:'receipt-'+match[1],status:req.method()==='POST'?'queued':'sent'})
    return route.fulfill({status:503,json:{detail:'offline'}})
  })
  await page.addInitScript(v=>localStorage.setItem('sentinel-language',v),lang)
  await page.goto('https://lab.invalid/#/notifications')
  const form=page.locator('form').filter({has:page.locator('select')}).first()
  for(const kind of ['teams','email']){
    await form.locator('select').first().selectOption(kind)
    await form.locator('input').first().fill('Lab '+kind)
    const fields=form.locator('input[type=password]')
    const values=kind==='email'?['sender@example.invalid','recipient@example.invalid','x'.repeat(32)]:['https://example.invalid/test']
    assert.equal(await fields.count(),values.length)
    for(const [i,v] of values.entries())await fields.nth(i).fill(v)
    await form.getByRole('button',{name:/Save channel|Kanalı kaydet/}).click()
    const row=page.getByRole('row').filter({hasText:'Lab '+kind})
    const send=row.getByRole('button',{name:/Send test|Deneme gönder/})
    await send.focus()
    await page.keyboard.press('Enter')
    await row.getByRole('status').filter({hasText:lang==='tr'?'Alıcı teyidi yok':'Recipient unconfirmed'}).waitFor()
  }
  assert.deepEqual(channels.map(c=>c.kind),['teams','email'])
  assert.deepEqual(errors,[])
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
  console.log(lang,width,'PASS')
  await page.close()
}

async function run(){
  const browser=await chromium.launch({channel:'chrome',headless:true})
  try{
    for(const lang of ['tr','en'])for(const width of [390,1366])await check(browser,lang,width)
  }finally{await browser.close()}
}
run().catch(e=>{console.error(e);process.exitCode=1})
