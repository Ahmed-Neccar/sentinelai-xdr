import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {candidate} from './candidate.mjs'

// Verify six CycloneDX JSON reports against the exact candidate before signing.
// This checks declared identity and content, not scanner provenance.
export function evidence(build, read) {
  const manifest=candidate(build)
  const reports={}
  for(const [name,digest] of Object.entries(manifest.images)) {
    const bytes=read(name)
    const bom=JSON.parse(bytes)
    assert.equal(bom.bomFormat,'CycloneDX')
    assert(['1.4','1.5','1.6','1.7'].includes(bom.specVersion))
    const image=bom.metadata.component
    assert.equal(image.type,'container')
    assert.equal(image.name,name)
    const hashes=image.hashes.filter(h=>h.alg==='SHA-256')
    assert.equal(hashes.length,1)
    assert.equal(typeof hashes[0].content,'string')
    assert.equal('sha256:'+hashes[0].content,digest)
    assert(Array.isArray(bom.components) && bom.components.length>0)
    for(const c of bom.components) {
      for(const field of [c.name,c.version]) assert(typeof field==='string' && field.trim())
    }
    reports[name]={sha256:createHash('sha256').update(bytes).digest('hex'),count:bom.components.length}
  }
  return {manifest,reports}
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  const [file,dir]=process.argv.slice(2)
  console.log(JSON.stringify(evidence(JSON.parse(readFileSync(file)),name=>
    readFileSync(join(dir,name+'.cdx.json'))),null,2))
}
