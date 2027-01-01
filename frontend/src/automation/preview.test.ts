import { expect, it } from 'vitest'
import { type Center, isCenter, isPreview, previewTotals } from './automationContract'
import { center, failed, preview, simulated, skipped, step, timelineStep, version } from './automationTestFixtures'

const fixture: unknown = center()
if (!isCenter(fixture)) throw Error('Invalid test center')
const snapshot: Center = fixture
const matches = (runs: unknown, plan = {}) => isPreview(runs, version(plan), snapshot)
const action = 'simulate_host_isolation'
const pair = [step(), step('local_case')]
const first = timelineStep()
const full = preview(simulated([first, timelineStep('local_case', 30, 30)]))

it('defaults omitted availability only for draft steps', () => {
  expect(matches(preview(), {steps: [{action, seconds: 30}]})).toBe(true)
  expect(matches(preview(), {steps: [{action, seconds: 30, unavailable: null}]})).toBe(false)
  expect(isPreview(preview(), version(), undefined)).toBe(false)
})

it('accepts an exact budget and a score equal to the threshold', () => {
  const plan = version({steps: pair, ttl_minutes: 1, minimum: 90})
  if (!isPreview(full, plan, snapshot)) throw Error('Expected a valid preview at both boundaries')
  expect(previewTotals(full)).toEqual({simulated: 1, skipped: 2, failed: 0, timeout: 0})
})

it.each([
  ['wrong order', full, {steps: [...pair].reverse()}],
  ['missing step', preview(), {steps: pair}],
  ['extra step', full, {}],
  ['wrong duration', preview(), {steps: [step(action, 29)]}],
  ['wrong scope', preview(), {scope: 'lab-b'}],
  ['wrong product', preview(simulated([{...first, product: 'Other'}])), {}],
  ['wrong effect', preview(simulated([{...first, effect: 'block'}])), {}],
  ['wrong failure product', preview({...failed(), failure: {...failed().failure, product: 'Other'}}),
    {steps: [step(action, 30, true)]}],
  ['unexpected failure', preview(failed()), {}],
  ['wrong failure action', preview(failed('local_case')), {steps: [step(action, 30, true)]}],
  ['missing undo', preview({...failed('local_case', 'failed', [first]), undo: []}),
    {steps: [step(), step('local_case', 30, true)]}]
] as const)('rejects a preview with %s', (_, runs, plan) => {
  expect(matches(runs, plan)).toBe(false)
})

it('stops at the first fault and prioritizes timeout over unavailability', () => {
  const unavailable = preview(failed())
  expect(matches(unavailable, {steps: [step(action, 30, true)]})).toBe(true)
  expect(previewTotals({'demo-1': failed()}).failed).toBe(1)
  expect(matches(preview(failed('simulate_failure')), {steps: [step('simulate_failure'), step()]})).toBe(true)
  const plan = {steps: [step(), step('local_case', 31, true)], ttl_minutes: 1}
  const timeout = preview(failed('local_case', 'timeout', [first]))
  expect(matches(timeout, plan)).toBe(true)
  expect(matches(preview(failed('local_case', 'failed', [first])), plan)).toBe(false)
})

it('checks all 404 trigger, scope and threshold combinations and 1212 flipped outcomes', () => {
  let combinations = 0
  for (const trigger of ['case', 'alert']) {
    for (const scope of ['lab-a', 'lab-b']) {
      for (let minimum = 0; minimum <= 100; minimum++) {
        const plan = {trigger, scope, minimum}
        const runs: Record<string, ReturnType<typeof skipped> | ReturnType<typeof simulated>> = {}
        for (const [id, [kind, lab, score]] of Object.entries(snapshot.samples)) {
          const reasons = []
          if (kind !== trigger) reasons.push('trigger')
          if (lab !== scope) reasons.push('scope')
          if (score < minimum) reasons.push('minimum')
          runs[id] = reasons.length ? skipped(reasons) : simulated()
        }
        expect(matches(runs, plan)).toBe(true)
        for (const [id, run] of Object.entries(runs)) {
          const wrong = run.status === 'skipped' ? simulated() : skipped()
          expect(matches({...runs, [id]: wrong}, plan)).toBe(false)
        }
        combinations++
      }
    }
  }
  expect(combinations).toBe(404)
})
