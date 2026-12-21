import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtempSync, readFileSync, writeFileSync, mkdirSync, rmSync} from 'node:fs'
import {spawnSync} from 'node:child_process'
import {tmpdir} from 'node:os'
import {join,resolve} from 'node:path'

test('encrypted backup, independent recovery, isolation, tamper rejection and rollback', t=>{
  const cwd = mkdtempSync(join(tmpdir(),'recovery-'))
  t.after(()=>rmSync(cwd,{recursive:true}))
  const run = (args,status=0)=>{
    const r = spawnSync(process.execPath,[resolve('scripts/recovery.mjs'),...args.split(' ')],{cwd})
    assert.equal(r.status,status,r.stderr.toString())
  }
  const put = (name,value)=>writeFileSync(join(cwd,name),value)
  const get = name=>readFileSync(join(cwd,name))
  put('archive','synthetic database')
  run('keygen a')
  run('keygen b')
  run('backup archive sealed a b')
  assert.ok(!get('sealed').includes(get('archive')))
  run('restore sealed first a')
  run('recover sealed second b')
  for(const folder of ['first','second']) assert.deepEqual(get(folder+'/backup.zip'),get('archive'))
  run('restore sealed first a',1)
  run('restore sealed wrong b',1)
  const bad = get('sealed')
  bad[120]^=1
  put('bad',bad)
  run('recover bad third b',1)
  put('current','1.1.0')
  put('previous','1.0.0')
  run('rollback .',1)
  mkdirSync(join(cwd,'1.0.0'))
  run('rollback .')
  assert.equal(String(get('current')),'1.0.0')
})
