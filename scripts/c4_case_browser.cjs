// Run in the repository root. Arguments specify the isolated test container and backend path.
const {chromium} = require('playwright-core')
const {spawn} = require('node:child_process')
const {createInterface} = require('node:readline')
const assert = require('node:assert/strict')
const path = require('node:path')

async function run() {
  const [container, backend, bridge] = process.argv.slice(2)
  assert(container && backend && bridge, 'supply test container, backend and bridge paths')
  const child = spawn('docker', ['exec', '-i', '-w', backend, container, 'python', bridge],
    {stdio: ['pipe', 'pipe', 'inherit']})
  const lines = createInterface({input: child.stdout})[Symbol.asyncIterator]()
  async function read() {
    const line = await lines.next()
    assert(!line.done, 'test database bridge stopped')
    return JSON.parse(line.value)
  }
  let browser
  try {
    assert((await read()).ready)
    for (const channel of ['msedge', 'chrome']) {
      browser = await chromium.launch({channel, headless:true})
      for (const width of [360, 1366]) for (const lang of ['tr','en']) {
        const page = await browser.newPage({viewport:{width,height:740}, reducedMotion:'reduce',
          serviceWorkers:'block'})
        const key = [channel,width,lang].join(' ')
        page.setDefaultTimeout(6000)
        let queue = Promise.resolve()
        await page.route('**/*', route => {
          const request = route.request()
          const url = new URL(request.url())
          if (url.origin !== 'https://lab.invalid') return route.abort()
          if (url.pathname === '/' || /^\/assets\/[\w.-]+$/.test(url.pathname))
            return route.fulfill({path:path.join('frontend/dist',
              url.pathname === '/' ? 'index.html' : url.pathname)})
          if (url.pathname === '/api/v1/auth/refresh')
            return route.fulfill({json:{access_token:'test',user:{
              id:'qa',email:'qa@example.invalid',roles:['analyst']}}})
          if (url.pathname === '/api/v1/cases' || request.method() === 'PATCH') {
            queue = queue.then(async () => {
              child.stdin.write(JSON.stringify({url:url.pathname+url.search,
                method:request.method(),body:request.postDataJSON()})+'\n')
              const result = await read()
              await route.fulfill(result)
            })
            return queue
          }
          return route.fulfill({json:{items:[],total:0}})
        })
        try {
          await page.addInitScript(value => localStorage.setItem('sentinel-language',value),lang)
          await page.goto('https://lab.invalid/#/cases')
          const status = page.locator('tr').filter({hasText:'Offline QA'}).locator('select').first()
          await status.waitFor()
          const index = await status.evaluate(e => e.selectedIndex === 1 ? 2 : 1)
          const expected = index === 1 ? 'investigating' : 'resolved'
          const response = page.waitForResponse(r => r.request().method() === 'PATCH')
          await status.selectOption({index})
          const result = await response
          assert.equal(result.status(),200,'PATCH HTTP '+result.status())
          assert.equal((await result.json()).status,expected)
          await page.reload()
          await status.waitFor()
          assert.equal(await status.inputValue(),expected,'reloaded status')
          console.log(key,'PASS')
        } catch (error) {
          console.log(key,'FAIL',error.message.split('\n')[0])
          process.exitCode = 1
        } finally { await page.close() }
      }
      await browser.close()
    }
  } finally {
    child.stdin.end('{"stop":true}\n')
    if (browser?.isConnected()) await browser.close()
  }
}
run().catch(error => {console.error(error); process.exitCode = 1})
