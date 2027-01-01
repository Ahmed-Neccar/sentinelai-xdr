const assert = require('node:assert/strict')
const test = require('node:test')
const {inventory} = require('./c4_release.cjs')
const {review} = require('./c4_notices.cjs')

function fixture() {
  const components = [{'bom-ref':'only',name:'fixture',version:'1'}]
  const report = {distribution:'BLOCKED pending review',notices:[
    {component:'only',status:'review',license:'MIT',texts:{LICENSE:'Example only'}}
  ]}
  return {components,report}
}

test('the actual source inventory and notice identities agree with the lock inputs',()=>{
  const bom = require('./c4_sbom.json')
  assert.deepEqual(inventory().components,bom.components)
  const result = review(bom.components,require('./c4_compliance.json'))
  assert.equal(result.count,bom.components.length)
  assert.equal(result.count,result.missing.length+result.review)
  assert.equal(result.decision,'HOLD')
})

test('a complete draft never grants approval',()=>{
  const {components,report} = fixture()
  const result = review(components,report)
  assert.deepEqual(result.missing,[])
  assert.equal(result.decision,'HOLD')
  assert.match(result.draft,/Example only/)
})

test('mismatched, extra and duplicate notices fail even if counts match',()=>{
  const {components,report} = fixture()
  const [row] = report.notices
  for (const notices of [[],[{...row,component:'other'}],[row,row]]) {
    assert.throws(()=>review(components,{...report,notices}))
  }
  assert.throws(()=>review([...components,...components],report))
  assert.throws(()=>review(components,{...report,distribution:'approved'}))
})

test('unknown or incomplete notices cannot be marked reviewed',()=>{
  const {components,report} = fixture()
  for (const change of [{license:'UNKNOWN'}, {license:' '}, {texts:{NOTICE:'only'}},
    {texts:{LICENSE:'  '}}, {texts:{LICENSE:'bad\ufffdencoding'}}, {texts:{LICENSE:123}}]) {
    const row = {...report.notices[0],...change}
    assert.throws(()=>review(components,{...report,notices:[row]}))
    const result = review(components,{...report,notices:[{...row,status:'missing'}]})
    assert.equal(result.missing.length,1)
    assert.equal(result.review,0)
  }
})
