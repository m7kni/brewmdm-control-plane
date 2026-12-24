import { useMemo, useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { StepUpPrompt } from '../../src/features/auth/step-up-prompt'
import type { StepUpMethod } from '../../src/lib/session-elevation'
import { createStepUpPromptController } from '../../src/lib/step-up'
import '../../src/style.css'

function readFixtureMethod(): StepUpMethod {
  const value = new URLSearchParams(location.search).get('method')
  return value === 'identity-provider' ? value : 'none'
}

function StepUpPromptFixture() {
  const method = useMemo(readFixtureMethod, [])
  const controller = useMemo(createStepUpPromptController, [])
  const elevatedUntil = useRef<Date | null>(null)
  const [providerCalls, setProviderCalls] = useState(0)
  const [outcome, setOutcome] = useState('idle')

  const elevation = useMemo(
    () => ({
      read: async () => ({
        method,
        elevatedUntil: elevatedUntil.current,
        windowSeconds: 300,
      }),
    }),
    [method],
  )

  return (
    <main>
      <button
        type="button"
        onClick={() => {
          setOutcome('pending')
          void controller.confirm().then((confirmed) => {
            setOutcome(confirmed ? 'confirmed' : 'declined')
          })
        }}
      >
        Open prompt
      </button>
      <output data-testid="prompt-outcome">{outcome}</output>
      <output data-testid="provider-calls">{providerCalls}</output>
      <StepUpPrompt
        controller={controller}
        elevation={elevation}
        identityProvider={async () => {
          setProviderCalls((count) => count + 1)
          elevatedUntil.current = new Date('2099-01-01T00:05:00Z')
          return 'confirmed'
        }}
      />
    </main>
  )
}

createRoot(document.getElementById('root')!).render(<StepUpPromptFixture />)
