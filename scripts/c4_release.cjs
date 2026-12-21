const fs = require('node:fs')
const crypto = require('node:crypto')
const {execFileSync} = require('node:child_process')
const hash = data => crypto.createHash('sha256').update(data).digest('hex')
const locks = ['backend/requirements.lock','backend/requirements-ml.txt','sensor/requirements.lock']
const npmLock = 'frontend/package-lock.json'

function inventory() {
  const components = []
  function add(type, name, version, source) {
    if (!version) throw Error(source)
    const purl = 'pkg:'+type+'/'+name.replace('@','%40')+'@'+version
    components.push({type:'library', name, version, purl, 'bom-ref':source+'#'+purl,
      properties:[{name:'sentinel:source',value:source}]})
  }
  for (const source of locks) {
    for (const line of fs.readFileSync(source,'utf8').split(/\r?\n/)) {
      if (!line || /^\s|^#/.test(line)) continue
      const match = /^([\w.-]+)(?:\[.*?\])?==([^\s;]+)/.exec(line)
      if (!match) throw Error('Unpinned input '+source)
      add('pypi',match[1].toLowerCase().replace(/[-_.]+/g,'-'),match[2],source)
    }
  }
  for (const [path,pkg] of Object.entries(JSON.parse(fs.readFileSync(npmLock)).packages)) {
    if (path) add('npm',pkg.name || path.split('node_modules/').pop(),pkg.version,path)
  }
  return {bomFormat:'CycloneDX',specVersion:'1.5',version:1,components}
}

function assess(rows, bom) {
  if (rows.length !== 17 || new Set(rows.map(r=>r.ref)).size !== 17) throw Error('Expected 17 unique updates')
  return rows.map(({ref,target})=>{
    const item = bom.components.find(c=>c['bom-ref']===ref)
    if (!item) throw Error('Unknown component')
    const parse = v => {
      if (!/^\d+\.\d+\.\d+$/.test(v)) throw Error('Manual version review required')
      return v.split('.').map(Number)
    }
    const a = parse(item.version), b = parse(target)
    const i = a.findIndex((n,j)=>n!==b[j])
    if (i<0 || b[i]<a[i]) throw Error('Expected upgrade')
    return {ref,target,change:['major','minor','patch'][i],
      gate:i===0 || !a[0]?'migration + regression':i===1?'integration + regression':'regression'}
  })
}

function build(commit, files) {
  if (!/^[a-f0-9]{40}$/.test(commit)) throw Error('Invalid commit')
  const entries = Object.keys(files).sort().map(path=>({
    path,sha256:hash(files[path]),data:files[path].toString('base64')
  }))
  return Buffer.from(JSON.stringify({format:'sentinel-source-v1',commit,entries}))
}

function sign(bytes,key) {
  if (key.asymmetricKeyType!=='ed25519') throw Error('Expected Ed25519')
  return crypto.sign(null,bytes,key)
}
function verify(bytes,signature,trustedKey,expectedCommit) {
  if (trustedKey.asymmetricKeyType!=='ed25519' || !crypto.verify(null,bytes,trustedKey,signature)) return false
  const pkg = JSON.parse(bytes)
  return pkg.format==='sentinel-source-v1' && pkg.commit===expectedCommit && pkg.entries.length>0 &&
    pkg.entries.every(e=>hash(Buffer.from(e.data,'base64'))===e.sha256)
}

function simulate() {
  const git = (...args)=>execFileSync('git',args,{maxBuffer:32*1024*1024})
  const commit = git('rev-parse','HEAD').toString().trim()
  const paths = [...locks,npmLock,'frontend/package.json']
  const sources = git('ls-tree','-r','--name-only',commit,'backend/app','sensor','frontend/src')
    .toString().trim().split('\n').filter(p=>/\.(py|ts|tsx|css)$/.test(p))
  paths.push(...sources)
  const files = Object.fromEntries(paths.map(p=>[p,git('show',commit+':'+p)]))
  const bytes = build(commit,files)
  const {privateKey,publicKey} = crypto.generateKeyPairSync('ed25519')
  const signature = sign(bytes,privateKey)
  if (!verify(bytes,signature,publicKey,commit)) throw Error('Verification failed')
  fs.writeFileSync('scripts/c4_inputs.json',bytes)
  fs.writeFileSync('scripts/c4_inputs.sig',signature)
  fs.writeFileSync('scripts/c4_inputs.pub',publicKey.export({type:'spki',format:'pem'}))
  console.log(commit,hash(bytes))
}

if (require.main===module) {
  const bom = inventory()
  fs.writeFileSync('scripts/c4_sbom.json',JSON.stringify(bom,null,2))
  console.log(bom.components.length)
  simulate()
  if (process.argv[2]) console.log(JSON.stringify(assess(JSON.parse(fs.readFileSync(process.argv[2])),bom)))
}
module.exports = {inventory,assess,build,sign,verify}

