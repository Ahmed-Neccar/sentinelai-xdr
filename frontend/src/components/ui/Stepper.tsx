import { Check, X } from 'lucide-react'
import type { Language } from '../../i18n'

export type Step = { key: string; label: string }
export type StepState = 'done' | 'current' | 'todo' | 'failed'

/** A horizontal progress bar of named steps. `failedAt` marks where the sequence stopped. */
const statusText = {
  en: { done: 'Completed', current: 'Current stage', todo: 'Not reached', failed: 'Failed' },
  tr: { done: 'Tamamlandı', current: 'Geçerli aşama', todo: 'Ulaşılmadı', failed: 'Başarısız' },
} satisfies Record<Language, Record<StepState, string>>

export default function Stepper({ steps, currentIndex, failedAt, label, language = 'en' }: { steps: Step[]; currentIndex: number; failedAt?: number; label: string; language?: Language }) {
  const stateOf = (position: number): StepState => {
    if (failedAt !== undefined && position === failedAt) return 'failed'
    if (failedAt !== undefined && position > failedAt) return 'todo'
    if (position < currentIndex) return 'done'
    if (position === currentIndex) return 'current'
    return 'todo'
  }
  return (
    <ol className="stepper" aria-label={label}>
      {steps.map((step, position) => {
        const state = stateOf(position)
        return (
          <li key={step.key} className={`step ${state}`} aria-current={state === 'current' ? 'step' : undefined}>
            <span className="step-dot" aria-hidden="true">{state === 'done' ? <Check aria-hidden="true" size={12} /> : state === 'failed' ? <X aria-hidden="true" size={12} /> : position + 1}</span>
            <span className="step-label">{step.label}</span>
            <span className="step-status">{statusText[language][state]}</span>
          </li>
        )
      })}
    </ol>
  )
}
