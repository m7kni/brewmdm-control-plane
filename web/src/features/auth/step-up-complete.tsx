import { useEffect, useState } from 'react'
import {
  identityProviderOutcomeMessage,
  parseOutcome,
  stepUpChannelMessage,
  stepUpChannelName,
  stepUpPopupName,
} from '../../lib/identity-provider-step-up'

/**
 * Where the identity provider returns a step-up (issue 1550 AC6). In the
 * popup it reports the outcome to the console tab and closes. Only the
 * originating attempt accepts the echoed nonce. This page never sends or
 * replays a request.
 */
export function StepUpComplete() {
  const [outcome] = useState(() =>
    parseOutcome(new URLSearchParams(window.location.search).get('result')),
  )
  const [returnedNonce] = useState(() =>
    new URLSearchParams(window.location.search).get('nonce'),
  )
  useEffect(() => {
    const channel = new BroadcastChannel(stepUpChannelName)
    channel.postMessage(stepUpChannelMessage(outcome, returnedNonce))
    channel.close()
    if (
      returnedNonce !== null &&
      window.name === stepUpPopupName(returnedNonce)
    )
      window.close()
  }, [outcome, returnedNonce])
  const message =
    outcome === 'confirmed'
      ? 'Confirmed. You can close this window and return to BrewMDM.'
      : identityProviderOutcomeMessage(outcome)
  return (
    <main className="step-up-complete">
      <p role="status">{message}</p>
    </main>
  )
}
