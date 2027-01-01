// Passively render the real contact component in an isolated, temporary Windows profile.
// No controller, login, scheduled task or endpoint is started.
const {execFileSync} = require('node:child_process')
const {createHash} = require('node:crypto')
const {createRequire} = require('node:module')
const fs = require('node:fs')
const {join, resolve} = require('node:path')
const {pathToFileURL} = require('node:url')
const {tmpdir} = require('node:os')
const assert = require('node:assert/strict')
const ui = resolve('frontend')
const esbuild = createRequire(join(ui,'package.json'))('esbuild')

const code = esbuild.buildSync({
  stdin: {resolveDir: ui, loader:'tsx', contents: [
    "import {createRoot} from 'react-dom/client'",
    "import {flushSync} from 'react-dom'",
    "import {SensorContact} from './src/features/sensors/SensorContact'",
    "const now = Date.parse('2026-01-01T12:00:00Z')",
    "const target = document.getElementById('content')",
    "const root = createRoot(target)",
    "const cases = [[null,'active','No contact recorded','Bağlantı kaydı yok'],",
    "['invalid','active','Contact time unavailable','Bağlantı zamanı bilinmiyor'],",
    "['2026-01-01T11:59:29Z','active','Signal delayed','Sinyal gecikti'],",
    "['2026-01-01T11:59:30Z','active','Current','Güncel'],",
    "['2026-01-01T11:59:59Z','revoked','Access revoked','Erişim iptal edildi'],",
    "['2026-01-01T12:00:00Z','active','Current','Güncel']]",
    "let total=0",
    "for (const language of ['en','tr']) for (const [last_seen_at,status,en,tr] of cases) {",
    " document.documentElement.lang=language",
    " flushSync(()=>root.render(<SensorContact sensor={{last_seen_at,status}} now={now} language={language}/>))",
    " const el=target.querySelector('span')",
    " if (!el || el.textContent!==(language==='en'?en:tr) || !el.getClientRects().length) throw Error('missing label')",
    " if (document.documentElement.scrollWidth>innerWidth) throw Error('overflow')",
    " total++",
    "}",
    "document.body.dataset.verified=String(total)"
  ].join('\n')},
  bundle:true, write:false, format:'iife', jsx:'automatic', minify:true,
  define:{'process.env.NODE_ENV':'"production"'}
}).outputFiles[0].text
assert.ok(!/<\/script/i.test(code))
const browser = [
  join(process.env.ProgramFiles, 'Google/Chrome/Application/chrome.exe'),
  join(process.env['ProgramFiles(x86)'], 'Microsoft/Edge/Application/msedge.exe')
].find(p=>fs.existsSync(p))
assert(browser, 'Requires an existing Windows Chromium browser')
const tmp = fs.mkdtempSync(join(tmpdir(), 'pilot-view-'))
try {
  const page = join(tmp, 'fixture.html')
  const hash = createHash('sha256').update(code).digest('base64')
  const policy = "default-src 'none'; connect-src 'none'; base-uri 'none'; script-src 'sha256-" +
    hash + "'; style-src 'unsafe-inline'"
  fs.writeFileSync(page, '<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="' +
    policy + '"><body><div id="content"></div><script>'+code+'</script></body>', {flag:'wx'})
  const dom = execFileSync(browser, ['--headless','--no-first-run','--disable-background-networking',
    '--disable-sync','--user-data-dir='+join(tmp,'profile'),'--window-size=390,760','--dump-dom',
    pathToFileURL(page).href], {encoding:'utf8',timeout:45000,stdio:['ignore','pipe','pipe']})
  assert.ok(dom.includes('data-verified="12"'), 'Passive TR/EN checks did not finish')
  console.log('LAB Windows Chromium contact renders 12/12, TR/EN, no external resources')
} finally {
  fs.rmSync(tmp, {recursive:true,force:true,maxRetries:8,retryDelay:250})
}
