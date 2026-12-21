import {candidate,verify} from "./candidate.mjs";
import {execFileSync} from "node:child_process";
import assert from "node:assert/strict";
import test from "node:test";

test("single revision and mandatory evidence",()=>{
  const sha = execFileSync("git",["rev-parse","HEAD"],{encoding:"utf8"}).trim();
  const build = Object.fromEntries(["backend","frontend","postgres","redis","nginx","prometheus"]
    .map((k,i)=>[k,{sha,digest:"sha256:"+String(i+1).repeat(64)}]));
  const m = candidate(build);
  assert.equal(m.compatibility.schema,"025");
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
