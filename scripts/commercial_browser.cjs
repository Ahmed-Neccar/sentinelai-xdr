const { chromium } = require('playwright-core')
const assert = require('node:assert/strict')
const path = require('node:path')

async function run() {
  const browser = await chromium.launch({ channel: 'msedge', headless: true })
  try {
    for (const width of [390, 1440]) {
      for (const [lang, heading] of [['en','Welcome back'], ['tr','Tekrar hoş geldiniz']]) {
        const page = await browser.newPage({ viewport: {width, height:844}, reducedMotion:'reduce' })
        page.setDefaultTimeout(4000)
        await page.route('**/*', route => {
          const url = new URL(route.request().url())
          if (url.origin !== 'https://lab.invalid') return route.abort()
          if (url.pathname === '/' || /^\/assets\/[\w.-]+$/.test(url.pathname))
            return route.fulfill({ path:path.join('frontend/dist',url.pathname === '/' ? 'index.html' : url.pathname) })
          return route.fulfill({status:401, json:{detail:'Denied'}})
        })
        await page.addInitScript(value => localStorage.setItem('sentinel-language',value), lang)
        await page.goto('https://lab.invalid/')
        await page.getByRole('heading',{name:heading}).waitFor()
        await page.keyboard.press('Tab')
        assert.equal(await page.locator('form input:first-of-type').first().evaluate(e => e === document.activeElement), true)
        await page.keyboard.press('Tab')
        await page.keyboard.press('Tab')
        assert.equal(await page.evaluate(() => document.activeElement.type),'password')
        await page.keyboard.type('synthetic-only')
        await page.keyboard.press('Enter')
        await page.locator('.form-error').waitFor()
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth &&
          matchMedia('(prefers-reduced-motion: reduce)').matches &&
          !document.getAnimations().some(a => a.effect.getTiming().iterations === Infinity)))
        console.log(width, lang, 'OK')
        await page.close()
      }
    }
  } finally { await browser.close() }
}
run().catch(error => {console.error(error); process.exitCode = 1})
