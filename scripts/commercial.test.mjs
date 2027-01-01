import test from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPairSync,sign,randomBytes,createHmac} from 'node:crypto'
import {mkdtempSync,rmSync} from 'node:fs'
import {join} from 'node:path'
import {Commercial,planPolicy,coversSeats,coversRetention,validSeatAllocation} from './commercial.mjs'
import {DatabaseSync} from 'node:sqlite'
import {bootstrap,handle} from './management.mjs'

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
  return {db,open,clock,apply,send,path}
}

test('internal policy bounds and explicit unlimited allocation',()=>{
  assert.deepEqual(planPolicy('Starter'),{label:'Demo/Free',seatLimit:2,retentionDefault:7,retentionLimit:7,ai:false,webhook:false})
  assert.deepEqual(planPolicy('Professional'),{label:'Pro',seatLimit:25,retentionDefault:30,retentionLimit:30,ai:true,webhook:true})
  assert.deepEqual(planPolicy('Enterprise'),{label:'Enterprise',seatLimit:null,retentionDefault:90,retentionLimit:null,ai:true,webhook:true})
  assert.equal(coversSeats('Starter',2),true); assert.equal(coversSeats('Starter',3),false)
  assert.equal(coversSeats('Professional',25),true); assert.equal(coversSeats('Professional',26),false)
  assert.equal(coversSeats('Enterprise',1000),true)
  assert.equal(coversRetention('Starter',7),true); assert.equal(coversRetention('Starter',8),false)
  assert.equal(coversRetention('Professional',30),true); assert.equal(coversRetention('Professional',31),false)
  assert.equal(coversRetention('Enterprise',365),true)
  for(const plan of ['Starter','Professional','Demo/Free','Pro','unknown']) assert.equal(validSeatAllocation(plan,null),false)
  assert.equal(validSeatAllocation('Enterprise',null),true)
  assert.equal(validSeatAllocation('Enterprise',25),true)
  assert.equal(validSeatAllocation('Enterprise',2147483647),true)
  assert.equal(validSeatAllocation('Enterprise',2147483648),false)
  assert.equal(coversSeats('Enterprise',2147483648),true)
  for(const bad of [undefined,0,-1,1.5,'25',NaN]) assert.equal(validSeatAllocation('Enterprise',bad),false)
})

test('management allocation validation matches wire policy without service or signing',()=>{
  const db=new DatabaseSync(':memory:')
  try {
    const token='x'.repeat(43)
    bootstrap(db,token)
    const put=(path,data)=>handle(db,'PUT','/api/v1/commercial/'+path,'Bearer '+token,JSON.stringify(data))[0]
    assert.equal(put('customers/synthetic',{name:'Synthetic'}),200)
    assert.equal(put('organizations/synthetic',{name:'Synthetic',customer:'synthetic'}),200)
    for(const [plan,seats,code] of [['Starter',2,200],['Starter',3,422],['Starter',null,422],['Professional',25,200],['Professional',26,422],['Professional',null,422],['Enterprise',null,200],['Enterprise',40,200],['Enterprise',2147483647,200],['Enterprise',2147483648,422],['Enterprise',undefined,422],['Pro',25,422]])
      assert.equal(put('entitlements/synthetic',{plan,seats}),code)
  } finally {db.close()}
})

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

test('future stored start has no active status or write in the synthetic sandbox',t=>{
  const {db,apply,path}=setup(t)
  assert.throws(()=>apply({start:1001}))
  apply()
  const fixture=new DatabaseSync(path)
  try {
    const state=JSON.parse(fixture.prepare("SELECT state FROM account WHERE site='demo'").get().state)
    state.license.start=1001
    fixture.prepare("UPDATE account SET state=? WHERE site='demo'").run(JSON.stringify(state))
  } finally {fixture.close()}
  const status=db.status()
  assert.equal(status.phase,'not_yet_valid')
  assert.equal(status.plan,undefined)
  assert.equal(status.write,false)
  assert.equal(status.read,true)
})

test('C1-20 seats, trial and downgrade',t=>{
  const {db,clock,apply}=setup(t)
  assert.throws(()=>apply({seats:3}))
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
  apply({revision:2,end:1300,plan:'Professional',seats:25})
  db.device('b')
  assert.equal(apply({revision:3,end:1300}).write,false)
  assert.equal(db.device('b',true).write,true)
})

test('Enterprise allocation is explicit and preserves a finite signed cap in the local sandbox',t=>{
  const {db,apply}=setup(t)
  for(const plan of ['Starter','Professional','unknown']) assert.throws(()=>apply({plan,seats:null}))
  assert.throws(()=>apply({plan:'Enterprise',seats:undefined}))
  apply({plan:'Enterprise',seats:2})
  db.device('one'); db.device('two')
  assert.throws(()=>db.device('three'))
  apply({revision:2,plan:'Enterprise',seats:null})
  for(let n=0;n<26;n++) db.device('synthetic-'+n)
  assert.equal(db.status().count,28)
  assert.equal(db.status().write,true)
  assert.equal(apply({revision:3,plan:'Enterprise',seats:27}).write,false)
  assert.equal(db.device('one',true).write,true)
})

test('C1-21 sandbox billing and durable deduplication',t=>{
  const {db,open,send}=setup(t)
  assert.throws(()=>send({},1000,db,' '))
  assert.throws(()=>send({},699))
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
  assert.equal(db.status().write,false)
})
