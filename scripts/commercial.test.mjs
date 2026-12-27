import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,sign,randomBytes,createHmac} from 'node:crypto'
import {mkdtempSync,rmSync} from 'node:fs'
import {join} from 'node:path'
import {Commercial} from './commercial.mjs'

function setup(t) {
  const {publicKey,privateKey}=generateKeyPairSync('ed25519')
  const secret=randomBytes(32)
  const dir=mkdtempSync(join(process.cwd(),'.commercial-test-'))
  const path=join(dir,'test.db')
  const handles=[]
  t.after(()=>{
    for(const db of handles) db.close()
    rmSync(dir,{recursive:true})
  })
  const clock={now:1000}
  function open(){
    const db=new Commercial(path,'demo',publicKey,secret,()=>clock.now)
    handles.push(db)
    return db
  }
  const db=open()
  function apply(fields={},target=db,tamper=''){
    const body=JSON.stringify({site:'demo',revision:1,kind:'paid',plan:'Starter',
      seats:1,start:900,end:1100,grace:50,...fields})
    return target.apply(body+tamper,sign(null,Buffer.from(body),privateKey))
  }
  function send(fields={},stamp=1000,target=db,tamper=''){
    const body=JSON.stringify({site:'demo',event:'a',sequence:1,subscription:'s',
      plan:'Starter',type:'paid',invoice:'i',currency:'TRY',cents:500,...fields})
    return target.notify(stamp,body+tamper,createHmac('sha256',secret).update(stamp+'.'+body).digest())
  }
  return {db,open,clock,apply,send}
}

test('C1-19 offline lifecycle',t=>{
  const {db,open,clock,apply}=setup(t)
  assert.throws(()=>apply({},db,' '))
  assert.throws(()=>apply({site:'foreign'}))
  assert.throws(()=>apply({grace:999999}))
  assert.equal(apply().phase,'paid')
  db.device('one')
  clock.now=1100
  assert.equal(db.device('one').phase,'grace')
  clock.now=1150
  assert.equal(db.status().write,false)
  const second=open()
  clock.now=1099
  assert.throws(()=>second.status())
  clock.now=1151
  assert.equal(apply({revision:2,end:2000},second).write,true)
  assert.equal(apply({revision:3,kind:'revoke'}).phase,'revoked')
  assert.throws(()=>apply({revision:2,end:2000}))
  assert.equal(second.status().write,false)
})

test('C1-20 seats, trial and downgrade',t=>{
  const {db,clock,apply}=setup(t)
  assert.throws(()=>apply({seats:51}))
  apply({kind:'trial',grace:0})
  db.device('a')
  assert.equal(db.device('a').count,1)
  db.append('a',{sample:42})
  assert.throws(()=>db.device('b'))
  clock.now=1100
  assert.equal(db.status().read,true)
  assert.throws(()=>db.append('a',{sample:43}))
  assert.deepEqual(db.history(),[{device:'a',payload:{sample:42}}])
  assert.throws(()=>db.device('a'))
  assert.throws(()=>apply({revision:2,kind:'trial',end:1200,grace:0}))
  apply({revision:2,end:1300,plan:'Professional',seats:100})
  db.device('b')
  assert.equal(apply({revision:3,end:1300}).write,false)
  assert.equal(db.device('b',true).write,true)
})

test('C1-21 sandbox billing and durable deduplication',t=>{
  const {db,open,send}=setup(t)
  assert.throws(()=>send({},1000,db,' '))
  assert.throws(()=>send({},699))
  assert.throws(()=>send({unrecognized:'value'}))
  assert.equal(send(),'active')
  assert.equal(send({},1000,open()),'duplicate')
  assert.throws(()=>send({cents:1}))
  assert.throws(()=>send({sequence:2,event:'b'}))
  const failed={sequence:2,event:'b',invoice:'ii',type:'failed'}
  assert.equal(send(failed),'past_due')
  assert.throws(()=>send({sequence:4,event:'c',invoice:'ii'}))
  assert.equal(send({sequence:3,event:'c',invoice:'ii'}),'active')
  assert.equal(db.invoice('ii').cents,500)
  assert.throws(()=>send({sequence:4,event:'d',type:'cancelled',plan:'Enterprise'}))
  assert.throws(()=>send({sequence:4,event:'d',type:'cancelled',extra:'x'.repeat(8200)}))
  assert.equal(send({sequence:4,event:'d',type:'cancelled'}),'cancelled')
  assert.throws(()=>send({sequence:5,event:'e',subscription:'next',invoice:'ii'}))
  assert.equal(send({sequence:5,event:'e',subscription:'next',invoice:'iii'}),'active')
  assert.equal(db.status().write,false)
})
