import { DatabaseSync } from 'node:sqlite'
import { verify, createHmac, timingSafeEqual } from 'node:crypto'

// Keep signed wire names stable; labels are presentation metadata only.
const policies = Object.freeze({
  Starter:Object.freeze({label:'Demo/Free',seatLimit:2,retentionDefault:7,retentionLimit:7,ai:false,webhook:false}),
  Professional:Object.freeze({label:'Pro',seatLimit:25,retentionDefault:30,retentionLimit:30,ai:true,webhook:true}),
  Enterprise:Object.freeze({label:'Enterprise',seatLimit:null,retentionDefault:90,retentionLimit:null,ai:true,webhook:true}),
})
export function planPolicy(plan) {
  return typeof plan==='string' && Object.hasOwn(policies,plan) ? policies[plan] : undefined
}
export function validSeatAllocation(plan,seats) {
  return seats===null ? plan==='Enterprise' : coversSeats(plan,seats) && seats<=2147483647
}
export function coversRetention(plan,days) {
  const p=planPolicy(plan)
  return !!p && positive(days) && (p.retentionLimit===null || days<=p.retentionLimit)
}
const day = 86400
const id = x => typeof x === 'string' && /^[A-Za-z0-9_-]{1,100}$/.test(x)
const positive = x => Number.isSafeInteger(x) && x > 0
function requireValid(ok) {
  if (!ok) throw new Error('Rejected commercial operation')
}

export class Commercial {
  #db
  #key
  #secret
  #site
  #clock
  constructor(path, site, publicKey, webhookSecret, clock = () => Math.floor(Date.now()/1000)) {
    requireValid(id(site) && publicKey.asymmetricKeyType === 'ed25519' &&
      Buffer.isBuffer(webhookSecret) && webhookSecret.length >= 32)
    this.#site = site
    this.#key = publicKey
    this.#secret = Buffer.from(webhookSecret)
    this.#clock = clock
    this.#db = new DatabaseSync(path)
    this.#db.exec(`
      CREATE TABLE IF NOT EXISTS account(site TEXT PRIMARY KEY, state TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS samples(site TEXT, device TEXT, payload TEXT);
      CREATE TABLE IF NOT EXISTS receipts(site TEXT, event TEXT, body TEXT, PRIMARY KEY(site,event));
      CREATE TABLE IF NOT EXISTS invoices(site TEXT, invoice TEXT, body TEXT, PRIMARY KEY(site,invoice));
    `)
    this.#db.prepare('INSERT OR IGNORE INTO account VALUES (?,?)')
      .run(site, JSON.stringify({time:0, revision:0, devices:[], sequence:0}))
  }
  close() { this.#db.close() }

  #update(action) {
    const db = this.#db
    db.exec('BEGIN IMMEDIATE')
    try {
      const state = JSON.parse(db.prepare('SELECT state FROM account WHERE site=?').get(this.#site).state)
      const now = this.#clock()
      requireValid(positive(now) && now >= state.time)
      state.time = now
      const result = action(state, now)
      db.prepare('UPDATE account SET state=? WHERE site=?').run(JSON.stringify(state), this.#site)
      db.exec('COMMIT')
      return result
    } catch (err) {
      db.exec('ROLLBACK')
      throw err
    }
  }

  // Signed snapshots also carry revocations to disconnected installations.
  apply(body, signature) {
    requireValid(typeof body === 'string' && verify(null, Buffer.from(body), this.#key, signature))
    const x = JSON.parse(body)
    return this.#update((s, now) => {
      requireValid(x.site === this.#site && positive(x.revision) && x.revision > s.revision)
      if (x.kind === 'revoke') {
        s.license = null
      } else {
        requireValid(['trial','paid'].includes(x.kind) && positive(x.start) && x.start <= now &&
          positive(x.end) && now < x.end && validSeatAllocation(x.plan,x.seats) &&
          Number.isInteger(x.grace) && x.grace >= 0 && x.grace <= 3*day)
        if (x.kind === 'trial') requireValid(!s.revision && !x.grace && x.end-x.start <= 14*day)
        s.license = x
      }
      s.revision = x.revision
      return this.#access(s, now)
    })
  }

  #access(s, now) {
    const l = s.license
    const phase = !l ? (s.revision ? 'revoked' : 'inactive') :
      !positive(l.start) || now < l.start ? 'not_yet_valid' :
      now < l.end ? l.kind : now < l.end+l.grace ? 'grace' : 'expired'
    return {phase, plan:phase==='not_yet_valid' ? undefined : l?.plan, count:s.devices.length, read:true,
      write:['paid','trial','grace'].includes(phase) && validSeatAllocation(l.plan,l.seats) &&
        (l.seats===null || s.devices.length<=l.seats),
      subscription:s.subscription}
  }
  status() { return this.#update((s,t) => this.#access(s,t)) }

  append(device, payload) {
    return this.#update((s,t) => {
      requireValid(this.#access(s,t).write && s.devices.includes(device))
      this.#db.prepare('INSERT INTO samples VALUES (?,?,?)')
        .run(this.#site, device, JSON.stringify(payload))
    })
  }

  history() {
    return this.#db.prepare('SELECT device,payload FROM samples WHERE site=? ORDER BY rowid')
      .all(this.#site).map(row => ({device:row.device, payload:JSON.parse(row.payload)}))
  }

  device(name, remove=false) {
    requireValid(id(name) && typeof remove === 'boolean')
    return this.#update((s,t) => {
      if (remove) s.devices = s.devices.filter(d => d !== name)
      else {
        const access = this.#access(s,t)
        requireValid(access.write)
        if (!s.devices.includes(name)) {
          requireValid(access.phase !== 'grace' && (s.license.seats===null || s.devices.length < s.license.seats))
          s.devices.push(name)
        }
      }
      return this.#access(s,t)
    })
  }

  // Local sandbox protocol. Payment never grants an unsigned entitlement.
  notify(timestamp, body, mac) {
    requireValid(positive(timestamp) && typeof body === 'string' && Buffer.byteLength(body)<=8192 && Buffer.isBuffer(mac) &&
      mac.length === 32 && timingSafeEqual(mac,
        createHmac('sha256',this.#secret).update(timestamp+'.'+body).digest()))
    const e = JSON.parse(body)
    return this.#update((s,t) => {
      requireValid(Math.abs(t-timestamp)<=300 && e.site===this.#site && id(e.event))
      const prior = this.#db.prepare('SELECT body FROM receipts WHERE site=? AND event=?')
        .get(e.site,e.event)
      if (prior) {
        requireValid(prior.body===body)
        return 'duplicate'
      }
      requireValid(e.sequence===s.sequence+1 && id(e.subscription) &&
        !!planPolicy(e.plan) && ['paid','failed','cancelled'].includes(e.type))
      const old = s.subscription
      if (old && old.status !== 'cancelled') requireValid(old.id===e.subscription)
      else requireValid(e.type==='paid' && old?.id !== e.subscription)
      if (e.type === 'cancelled') requireValid(e.plan===old.plan)
      if (e.type !== 'cancelled') {
        requireValid(id(e.invoice) && positive(e.cents) && e.currency==='TRY')
        const previous = this.invoice(e.invoice)
        requireValid(!previous || (previous.type==='failed' && previous.subscription===e.subscription &&
          previous.cents===e.cents && previous.plan===e.plan && e.type==='paid'))
        this.#db.prepare('INSERT OR REPLACE INTO invoices VALUES (?,?,?)').run(e.site,e.invoice,body)
      }
      this.#db.prepare('INSERT INTO receipts VALUES (?,?,?)').run(e.site,e.event,body)
      s.sequence = e.sequence
      s.subscription = {id:e.subscription, plan:e.plan,
        status:({paid:'active',failed:'past_due',cancelled:'cancelled'})[e.type]}
      return s.subscription.status
    })
  }
  invoice(number) {
    const row = this.#db.prepare('SELECT body FROM invoices WHERE site=? AND invoice=?')
      .get(this.#site,number)
    return row && JSON.parse(row.body)
  }
}

export function coversSeats(plan, seats) {
  const p=planPolicy(plan)
  return !!p && positive(seats) && (p.seatLimit===null || seats<=p.seatLimit)
}
