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
