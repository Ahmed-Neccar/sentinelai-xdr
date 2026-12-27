import {candidate,verify} from "./candidate.mjs";
import {execFileSync} from "node:child_process";
import assert from "node:assert/strict";
import test from "node:test";

test("single revision and mandatory evidence",()=>{
  const sha = execFileSync("git",["rev-parse","HEAD"],{encoding:"utf8"}).trim();
  const build = Object.fromEntries(["backend","frontend","postgres","redis","nginx","prometheus"]
    .map((k,i)=>[k,{sha,digest:"sha256:"+String(i+1).repeat(64)}]));
  const m = candidate(build);
  assert.equal(m.compatibility.schema,"026");
  verify(m,build);
  for (const section of [m,m.images,m.compatibility,m.locks]) {
    for (const k of Object.keys(section)) {
      const old = section[k];
      delete section[k];
      assert.throws(()=>verify(m,build));
      section[k] = old;
    }
  }
  assert.throws(()=>candidate({...build,backend:{...build.backend,sha:"a".repeat(40)}}));
  assert.throws(()=>candidate({...build,frontend:{sha,digest:"latest"}}));
});

test("image SBOMs require all six matching container digests and populated components",async()=>{
  const {evidence}=await import('./image-evidence.mjs')
  const sha=execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).trim()
  const build=Object.fromEntries(['backend','frontend','postgres','redis','nginx','prometheus']
    .map((name,i)=>[name,{sha,digest:'sha256:'+String(i+1).repeat(64)}]))
  const report=name=>({bomFormat:'CycloneDX',specVersion:'1.6',metadata:{component:{
    type:'container',name,hashes:[{alg:'SHA-256',content:build[name].digest.slice(7)}]}},
    components:[{name:'demo',version:'1'}]})
  const result=evidence(build,name=>JSON.stringify(report(name)))
  assert.equal(Object.keys(result.reports).length,6)
  assert.throws(()=>evidence(build,name=>{
    const bom=report(name)
    const hash=bom.metadata.component.hashes[0]
    hash.content=[hash.content]
    return JSON.stringify(bom)
  }))
  assert.throws(()=>evidence(build,name=>JSON.stringify({...report(name),components:[]})))
  assert.throws(()=>evidence(build,()=>JSON.stringify(report('backend'))))
  assert.throws(()=>evidence(build,name=>JSON.stringify(report(name)).replace('11111111','00000000')))
})
