const test = require('node:test')
const assert = require('node:assert/strict')
const review = require('./c4_compat.cjs')
const {inventory} = require('./c4_release.cjs')

test('17 simulated targets against actual locks, including peer constraints', () => {
  const components = inventory().components
  const rows = ['react','react-dom', ...components.filter(c => c.purl.startsWith('pkg:pypi/') &&
    /^\d+\.\d+\.\d+$/.test(c.version)).slice(0,15)].map(c => {
    if (typeof c === 'string') c = components.find(x => x['bom-ref'].startsWith('node_modules/'+c+'#'))
    return {ref:c['bom-ref'], target:c.name === 'react-dom' ? '18.3.2' : '9999.0.0'}
  })
  const [react, dom, ...pins] = review(rows)
  assert.ok(react.conflicts.some(e => e.owner === 'node_modules/react-dom' && e.field === 'peerDependencies'))
  assert.ok(react.conflicts.some(e => e.owner === 'frontend'))
  assert.ok(dom.checks.length && !dom.conflicts.length)
  assert.ok(pins.every(p => p.conflicts[0].range === '==' + p.current))
  assert.throws(() => review([...rows.slice(1),rows[1]]), /unique/)
})
