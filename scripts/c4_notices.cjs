// Produce a local review draft. Never grant legal or distribution approval.
const assert = require('node:assert/strict')
const {createHash} = require('node:crypto')
const fs = require('node:fs')
const {join,basename} = require('node:path')
const {inventory} = require('./c4_release.cjs')
const hash = bytes => createHash('sha256').update(bytes).digest('hex')
const usable = value => typeof value === 'string' && value.trim() && !value.includes('\ufffd')

function review(components, report) {
  assert.match(report.distribution, /^BLOCKED\b/)
  assert.ok(Array.isArray(components) && components.length)
  const refs = components.map(c=>c['bom-ref'])
  assert.equal(new Set(refs).size,refs.length)
  assert.deepEqual(report.notices.map(n=>n.component),refs)
  const missing = []
  const draft = ['DRAFT FOR REVIEW ONLY — NOT CLEARED FOR DISTRIBUTION']
  for (const row of report.notices) {
    const ref = row.component
    const reasons = []
    if (!usable(row.license) || /^(unknown|none|noassertion)$/i.test(row.license.trim())) {
      reasons.push('license')
    }
    const texts = Object.entries(row.texts || {})
    if (!texts.some(([path,text])=>/^(licen[cs]e|copying)/i.test(basename(path)) && usable(text))) {
      reasons.push('license text')
    }
    if (texts.some(([,text])=>!usable(text))) reasons.push('invalid text')
    assert.ok(['missing','review'].includes(row.status))
    if (row.status === 'missing') {
      missing.push({ref,reasons:reasons.length ? reasons : ['source review pending']})
      draft.push(ref+' — MISSING, see review.json')
      continue
    }
    assert.deepEqual(reasons,[],ref+' cannot be marked review')
    draft.push(ref, row.license, ...texts.map(([path,text])=>path+'\n'+text))
  }
  return {decision:'HOLD',count:refs.length,review:refs.length-missing.length,
    missing,draft:draft.join('\n\n')+'\n'}
}

if (require.main === module) {
  const [dir,mode] = process.argv.slice(2)
  if (!dir || !['--draft','--require-complete'].includes(mode)) {
    throw Error('Use a new output directory and --draft or --require-complete')
  }
  const bom = fs.readFileSync('scripts/c4_sbom.json')
  const evidence = fs.readFileSync('scripts/c4_compliance.json')
  const {components} = inventory()
  assert.deepEqual(JSON.parse(bom).components,components)
  const {draft,...result} = review(components,JSON.parse(evidence))
  result.sha256 = {inventory:hash(bom),compliance:hash(evidence),draft:hash(draft)}
  fs.mkdirSync(dir,{mode:0o700})
  const options = {flag:'wx',mode:0o600}
  fs.writeFileSync(join(dir,'NOTICE.draft.txt'),draft,options)
  fs.writeFileSync(join(dir,'review.json'),JSON.stringify(result,null,2)+'\n',options)
  console.log('HOLD:',result.count,'entries,',result.missing.length,'missing')
  if (mode === '--require-complete' && result.missing.length) process.exitCode = 1
}
module.exports = {review}
