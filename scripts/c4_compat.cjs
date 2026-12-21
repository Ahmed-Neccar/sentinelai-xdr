const fs = require('node:fs')
const semver = require(require.resolve('semver', {paths: [require('node:path').resolve('frontend')]}))
const {inventory, assess} = require('./c4_release.cjs')

function review(rows) {
  const bom = inventory()
  const packages = JSON.parse(fs.readFileSync('frontend/package-lock.json')).packages
  return assess(rows, bom).map(decision => {
    const item = bom.components.find(c => c['bom-ref'] === decision.ref)
    const source = item.properties[0].value
    const conflicts = []
    const checks = []
    if (source.startsWith('node_modules/')) {
      for (const [owner, pkg] of Object.entries(packages)) {
        for (const field of ['dependencies', 'peerDependencies', 'optionalDependencies', 'devDependencies']) {
          if (owner && field === 'devDependencies') continue
          const range = pkg[field]?.[item.name]
          if (!range) continue
          let parent = owner
          while (true) {
            const path = (parent ? parent + '/' : '') + 'node_modules/' + item.name
            if (packages[path]) {
              if (path === source) {
                const edge = {owner: owner || 'frontend', field, range}
                checks.push(edge)
                if (!semver.satisfies(decision.target, range)) conflicts.push(edge)
              }
              break
            }
            if (!parent) break
            parent = parent.split('/node_modules/').slice(0,-1).join('/node_modules/')
          }
        }
      }
    } else {
      conflicts.push({owner:source, range:'==' + item.version})
    }
    return {...decision, current:item.version, checks, conflicts,
      status: conflicts.length ? 'requires dependency changes' : 'requires integration verification'}
  })
}

if (require.main === module) {
  console.log(JSON.stringify(review(JSON.parse(fs.readFileSync(process.argv[2]))), null, 2))
}
module.exports = review
