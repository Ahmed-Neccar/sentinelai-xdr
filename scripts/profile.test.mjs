import test from 'node:test'
import assert from 'node:assert/strict'
import { assessProfile } from './profile.mjs'

// Synthetic inputs only. No customer measurements or vendor quotes.
const sample = { plan: 'Professional', devices: 25, averageEps: 100, peakEps: 500,
  storedBytesPerEvent: 1000, days: 30, usableGBPerNode: 200,
  sustainedEpsPerNode: 500, nodeCostCents: 100000, monthlySeatCents: 400,
  hardwareBudgetCents: 200000, annualLicenseBudgetCents: 120000 }

test('storage drives sizing and both budgets match exactly', () => {
  assert.deepEqual(assessProfile(sample), { bytes: 259200000000, storageNodes: 2,
    throughputNodes: 1, nodes: 2, hardwareCents: 200000,
    annualLicenseCents: 120000, firstYearCents: 320000,
    hardwareFits: true, licenseFits: true, customerValidation: 'pending' })
})
test('peak and seat growth exceed separate budgets', () => {
  const result = assessProfile({...sample, plan:'Enterprise', devices:26, peakEps:1001})
  assert.equal(result.nodes, 3)
  assert.equal(result.hardwareFits, false)
  assert.equal(result.licenseFits, false)
  assert.equal(assessProfile({...sample, plan:'Enterprise', devices:501}).hardwareFits, true)
})
test('reject inconsistent estimates', () => {
  for (const change of [{devices:26}, {plan:'Starter', devices:3}, {plan:'Starter',devices:2,days:8}, {days:31},
    {peakEps:99}, {days:0}, {monthlySeatCents:1.1}, {nodeCostCents:Number.MAX_SAFE_INTEGER}])
    assert.throws(() => assessProfile({...sample,...change}), RangeError)
})

import { assessResilience } from './profile.mjs'

test('one spare worker and three database hosts with separate shortfalls', () => {
  assert.deepEqual(assessResilience({...sample, annualLicenseBudgetCents:119999}, 50000),
    { workers:3, databaseHosts:3, hardwareCents:450000, firstYearCents:570000,
      hardwareShortfallCents:250000, licenseShortfallCents:1, customerValidation:'pending' })
  assert.equal(assessResilience({...sample, peakEps:1501}, 50000).workers, 5)
  for (const price of [0, -1, 1.5, Number.MAX_SAFE_INTEGER])
    assert.throws(() => assessResilience(sample, price), RangeError)
})

import {estimate} from './customer-estimate.mjs'

test('C1-25 aggregate input cannot assert customer approval or include identifying fields', () => {
  const profile = {...sample, databaseHostCents:50000, currency:'TRY'}
  const result = estimate(profile)
  assert.equal(result.customerValidation, 'pending')
  assert.equal(result.resilient.firstYearCents, 570000)
  assert.equal(result.baseline.nodes, 2)
  for (const change of [{customerValidation:'passed'}, {email:'synthetic@example.invalid'},
    {currency:'x'}, {databaseHostCents:0}, {days:1.5}, {peakEps:0}]) {
    assert.throws(() => estimate({...profile, ...change}))
  }
})
