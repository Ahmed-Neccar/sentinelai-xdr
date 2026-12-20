import { afterEach, expect, it } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import { RiskContext } from './RiskContext'

afterEach(cleanup)

it('keeps zero distinct from an unavailable score', () => {
  render(<RiskContext language="en" detail={{score:0,score_kind:'model',evidence_events:[]}}/>)
  expect(screen.getByText(/Detector score · 0 · model/)).toBeTruthy()
  expect(screen.getByText(/No linked events/)).toBeTruthy()
})

it('identifies a severity fallback and missing evidence in Turkish', () => {
  render(<RiskContext language="tr" detail={{score:null,evidence_events:[]}}/>)
  expect(screen.getByText(/önem düzeyinden/)).toBeTruthy()
  expect(screen.getByText(/İncelenecek bağlı olay yok/)).toBeTruthy()
})

it('shows negative decision scores without treating them as probabilities', () => {
  render(<RiskContext language="en" detail={{score:-0.4,score_kind:'isolation_forest_decision_function',evidence:{threshold:-0.2},linked_events:['x','x'],evidence_events:[]}}/>)
  expect(screen.getByText(/Detector score · -0.4/)).toBeTruthy()
  expect(screen.getByText(/Score below threshold/)).toBeTruthy()
  expect(screen.getByText(/not a probability/)).toBeTruthy()
  expect(screen.getByText(/Linked events without details · 1/)).toBeTruthy()
  expect(screen.queryByText(/uses the severity/)).toBeNull()
})
