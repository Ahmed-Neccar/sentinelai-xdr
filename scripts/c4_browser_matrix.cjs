/* Run from the repository root after the frontend build. No API or network required. */
const { chromium } = require('playwright-core')
const assert = require('node:assert/strict')
const path = require('node:path')

async function exercise(browser, width, lang, section) {
  const page = await browser.newPage({
    viewport: {width, height: 740}, reducedMotion: 'reduce', serviceWorkers: 'block'
  })
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  page.setDefaultTimeout(5000)
  try {
    await page.route('**/*', route => {
      const url = new URL(route.request().url())
      if (url.origin !== 'https://lab.invalid') return route.abort()
      if (url.pathname === '/' || /^\/assets\/[\w.-]+$/.test(url.pathname))
        return route.fulfill({path: path.join('frontend/dist',
          url.pathname === '/' ? 'index.html' : url.pathname)})
      if (url.pathname.endsWith('/auth/refresh'))
        return route.fulfill({json: {access_token: 'test', user: {
          id: 'qa', email: 'qa@example.invalid', roles: ['analyst']
        }}})
      return route.fulfill({status: 503, json: {detail: 'Offline'}})
    })
    await page.addInitScript(value => localStorage.setItem('sentinel-language', value), lang)
    await page.goto('https://lab.invalid/#/' + section)
    const main = page.getByRole('main')
    await main.waitFor()
    const skip = page.getByRole('link', {name: lang === 'tr' ? 'İçeriğe geç' : 'Skip to content'})
    await skip.waitFor({state:'attached'})
    await page.keyboard.press('Tab')
    assert(await skip.evaluate(e => e === document.activeElement), 'skip focus')
    await page.keyboard.press('Enter')
    assert(await main.evaluate(e => e === document.activeElement), 'main focus')
    assert.equal(await page.locator('html').getAttribute('lang'), lang)
    assert.equal(await page.locator('[aria-current=page]').count(), 1)
    assert.equal(await page.evaluate(() => location.hash), '#/' + section)
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth &&
      matchMedia('(prefers-reduced-motion: reduce)').matches &&
      !document.getAnimations().some(a => a.effect.getTiming().iterations === Infinity)),
      'viewport or motion')
    assert.deepEqual(errors, [])
  } finally { await page.close() }
}

async function run() {
  for (const channel of ['msedge', 'chrome']) {
    const browser = await chromium.launch({channel, headless:true})
    try {
      for (const width of [360, 1366]) for (const lang of ['tr', 'en'])
        for (const section of ['detections', 'cases', 'events']) {
          const key = [channel, browser.version(), width, lang, section].join(' ')
          try {
            await exercise(browser, width, lang, section)
            console.log(key, 'PASS')
          } catch (error) {
            console.log(key, 'FAIL', error.message.split('\n')[0])
            process.exitCode = 1
          }
        }
    } finally { await browser.close() }
  }
}
run().catch(error => {console.error(error); process.exitCode = 1})
