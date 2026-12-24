import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { Button, Dialog, Toast } from '../../components'
import {
  browserIdentityProviderEnvironment,
  cancelIdentityProviderStepUp,
  identityProviderOutcomeMessage,
  type IdentityProviderAttemptOutcome,
  type IdentityProviderCancellation,
  startIdentityProviderStepUp,
  stepUpWithIdentityProvider,
} from '../../lib/identity-provider-step-up'
import {
  createElevationClient,
  elevationEvents,
  readCSRFCookie,
  type ElevationClient,
  type SessionElevation,
} from '../../lib/session-elevation'
import {
  runBoundStepUpCeremony,
  stepUpPrompt,
  type StepUpCeremonyOutcome,
  type StepUpPromptController,
} from '../../lib/step-up'

type PromptFeedback =
  | { readonly generation: number; readonly phase: 'waiting' }
  | {
      readonly generation: number
      readonly phase: 'failed'
      readonly message: string
    }

type ProviderConfirmation = {
  readonly generation: number
  readonly abort: AbortController
  waiting: boolean
}

const elevationUnreadMessage =
  'The server could not say how this session confirms. Check the status before trying again.'

const defaultElevation = createElevationClient()

/** Runs an identity-provider step-up; it never sees the refused request. */
export type IdentityProviderStepUp = (
  windowSeconds: number,
  signal?: AbortSignal,
  report?: (outcome: IdentityProviderCancellation) => void,
) => Promise<IdentityProviderAttemptOutcome>

const browserIdentityProviderStepUp: IdentityProviderStepUp = async (
  windowSeconds,
  signal,
  report,
) => {
  const csrf = readCSRFCookie(document.cookie)
  if (csrf === null) return 'failed'
  const fetcher = (input: RequestInfo | URL, init?: RequestInit) =>
    window.fetch(input, init)
  const timeoutMs = windowSeconds * 1000
  return await stepUpWithIdentityProvider(
    (returnNonce) => startIdentityProviderStepUp(fetcher, csrf, returnNonce),
    browserIdentityProviderEnvironment(timeoutMs),
    signal === undefined || report === undefined
      ? undefined
      : {
          signal,
          settle: (attemptRef) =>
            cancelIdentityProviderStepUp(
              fetcher,
              csrf,
              attemptRef,
              AbortSignal.timeout(timeoutMs),
            ),
          report,
        },
  )
}

/** The identity-provider ceremony of the prompt; it never throws. */
export function identityProviderStepUpCeremony(
  identityProvider: IdentityProviderStepUp,
  windowSeconds: number,
  readElevation: ElevationClient['read'],
  signal?: AbortSignal,
  report?: (outcome: IdentityProviderCancellation) => void,
  isCurrent: () => boolean = () => true,
): () => Promise<StepUpCeremonyOutcome> {
  return async () => {
    let outcome: IdentityProviderAttemptOutcome
    try {
      outcome = await identityProvider(windowSeconds, signal, report)
    } catch {
      outcome = 'failed'
    }
    if (outcome !== 'confirmed')
      return {
        kind: 'failed',
        message: identityProviderOutcomeMessage(outcome),
      }
    // The popup result is not the session's current authority. Another tab
    // may have ended elevation or signed out before this request is retried.
    const revision = elevationEvents.revision()
    const timeout = AbortSignal.timeout(windowSeconds * 1000)
    const verification =
      signal === undefined ? timeout : AbortSignal.any([signal, timeout])
    try {
      if (verification.aborted || !isCurrent()) throw new Error('superseded')
      const current = await readElevation(verification)
      if (
        !verification.aborted &&
        isCurrent() &&
        revision === elevationEvents.revision() &&
        current.method === 'identity-provider' &&
        current.elevatedUntil !== null
      ) {
        elevationEvents.notify()
        return { kind: 'confirmed' }
      }
    } catch {
      // If the server cannot confirm elevation, do not retry the action.
    }
    if (
      !signal?.aborted &&
      isCurrent() &&
      revision === elevationEvents.revision()
    )
      elevationEvents.notify()
    return {
      kind: 'failed',
      message:
        'Elevated access could not be verified. Try again, or cancel and check the account menu for current status.',
    }
  }
}

/**
 * The in-place step-up prompt (issue 1550). It opens when a sensitive request
 * is refused with step-up-required, confirms this same session with the
 * identity provider, and lets the refused request be
 * sent again. The page behind it, and every form on it, stays as it was.
 * Cancel hands the refusal back to the control, which shows the recovery
 * step beside it.
 */
export function StepUpPrompt({
  controller = stepUpPrompt,
  elevation = defaultElevation,
  identityProvider = browserIdentityProviderStepUp,
}: {
  readonly controller?: StepUpPromptController
  readonly elevation?: Pick<ElevationClient, 'read'>
  readonly identityProvider?: IdentityProviderStepUp
}) {
  const state = useSyncExternalStore(controller.subscribe, controller.state)
  const [feedback, setFeedback] = useState<PromptFeedback | null>(null)
  const [cancellationNotice, setCancellationNotice] = useState<{
    generation: number
    outcome: IdentityProviderCancellation
  } | null>(null)
  const active = useRef<ProviderConfirmation | null>(null)
  const noticeOwner = useRef<ProviderConfirmation | null>(null)
  const waiting =
    feedback?.generation === state.generation && feedback.phase === 'waiting'
  const failure =
    feedback?.generation === state.generation && feedback.phase === 'failed'
      ? feedback.message
      : ''
  const cancellation =
    cancellationNotice?.generation === state.generation
      ? cancellationNotice.outcome
      : 'cancelled'
  const manual = state.manual
  const [readback, setReadback] = useState<{
    generation: number
    retry: number
    value: SessionElevation | null
  } | null>(null)
  const [retry, setRetry] = useState(0)
  const read =
    readback?.generation === state.generation && readback.retry === retry
      ? readback
      : null
  // Until the status is read the prompt waits for it; it confirms with the
  // identity provider only when the session explicitly supports that method.
  const method =
    manual !== null ||
    read?.value == null ||
    read.value.method === 'identity-provider'
      ? 'identity-provider'
      : 'none'
  const windowSeconds = read?.value?.windowSeconds ?? 0
  const unread = method === 'identity-provider' && windowSeconds === 0
  const manualUnavailable =
    manual !== null &&
    read?.value != null &&
    (read.value.method !== 'identity-provider' ||
      read.value.elevatedUntil !== null)
  const readFailed = unread && read !== null && read.value === null

  useEffect(() => {
    if (!state.open) return
    const abort = new AbortController()
    const signal =
      manual === null
        ? abort.signal
        : AbortSignal.any([
            abort.signal,
            AbortSignal.timeout(manual.windowSeconds * 1000),
          ])
    const apply = (value: SessionElevation | null) => {
      if (abort.signal.aborted || manual?.isCurrent() === false) return
      setReadback({ generation: state.generation, retry, value })
    }
    void elevation.read(signal).then(apply, () => apply(null))
    return () => abort.abort()
  }, [state.open, state.generation, elevation, manual, retry])

  useEffect(
    () => () => {
      noticeOwner.current = null
    },
    [],
  )

  useEffect(() => {
    if (!state.open) return
    const generation = state.generation
    return () => {
      const attempt = active.current
      if (attempt?.generation === generation) {
        active.current = null
        attempt.abort.abort()
      }
    }
  }, [state.open, state.generation])

  const cancel = () => {
    if (!controller.settle(state.generation, false)) return
    if (manual?.isCurrent()) manual.onCancel()
    const attempt = active.current
    if (attempt?.generation === state.generation) {
      active.current = null
      attempt.abort.abort()
    }
  }

  // The ceremony is bound to the prompt it was started from (issue 1658): if
  // that prompt is cancelled while the ceremony is pending and another prompt
  // opens, the late outcome settles nothing and changes nothing on screen.
  const confirm = async () => {
    const current = controller.state()
    const previous = active.current
    if (
      !current.open ||
      current.generation !== state.generation ||
      manual?.isCurrent() === false ||
      method !== 'identity-provider' ||
      unread ||
      manualUnavailable ||
      (previous?.generation === state.generation && previous.waiting)
    )
      return
    const attempt: ProviderConfirmation = {
      generation: state.generation,
      abort: new AbortController(),
      waiting: true,
    }
    active.current = attempt
    noticeOwner.current = attempt
    // A retry abandons the previous attempt, not the new one. Its eventual
    // cancellation reply is not feedback for the current confirmation.
    previous?.abort.abort()
    setCancellationNotice(null)
    setFeedback({ generation: state.generation, phase: 'waiting' })
    const outcome = await runBoundStepUpCeremony(
      controller,
      identityProviderStepUpCeremony(
        identityProvider,
        windowSeconds,
        (signal) => elevation.read(signal),
        attempt.abort.signal,
        (result) => {
          if (
            noticeOwner.current === attempt &&
            controller.state().generation === attempt.generation &&
            manual?.isCurrent() !== false
          ) {
            elevationEvents.notify()
            setCancellationNotice({
              generation: attempt.generation,
              outcome: result,
            })
          }
        },
        () => {
          const latest = controller.state()
          return (
            active.current === attempt &&
            latest.open &&
            latest.generation === attempt.generation &&
            manual?.isCurrent() !== false
          )
        },
      ),
    )
    if (active.current === attempt) {
      if (outcome?.kind === 'failed') {
        // The popup ended, but the attempt may still need explicit cancellation.
        attempt.waiting = false
      } else {
        active.current = null
        if (outcome === null) attempt.abort.abort()
      }
    }
    if (
      outcome?.kind === 'failed' &&
      controller.state().generation === state.generation
    ) {
      setFeedback({
        generation: state.generation,
        phase: 'failed',
        message: outcome.message,
      })
    }
  }

  const unavailable = method === 'none' || manualUnavailable
  const settlementMessage =
    cancellation === 'unconfirmed'
      ? 'The server could not confirm cancellation. Check current elevation status in the account menu.'
      : 'The server had already decided this sign-in attempt. Check current elevation status in the account menu.'
  return (
    <>
      {cancellation === 'cancelled' || state.open ? null : (
        <div className="step-up-cancellation-notice">
          <Toast
            type={cancellation === 'unconfirmed' ? 'warning' : 'info'}
            title={
              cancellation === 'unconfirmed'
                ? 'Cancellation unconfirmed'
                : 'Sign-in confirmation already settled'
            }
            message={settlementMessage}
            onDismiss={() => setCancellationNotice(null)}
          />
        </div>
      )}
      <Dialog
        open={state.open}
        portal
        title="Confirm with your identity provider"
        onClose={cancel}
        actions={
          <>
            <Button variant="secondary" onClick={cancel}>
              Cancel
            </Button>
            {readFailed ? (
              <Button onClick={() => setRetry((count) => count + 1)}>
                Retry status
              </Button>
            ) : unavailable ? null : (
              <Button
                loading={waiting}
                disabled={unread}
                onClick={() => void confirm()}
              >
                {waiting
                  ? 'Waiting for your identity provider…'
                  : manual !== null && failure !== ''
                    ? 'Try again'
                    : 'Continue to identity provider'}
              </Button>
            )}
          </>
        }
      >
        <p>
          {manual !== null
            ? manualUnavailable
              ? 'This session does not currently need or support on-demand confirmation. Check the account menu for current status.'
              : 'Sensitive actions need a recent sign-in. Confirm with your identity provider in a separate window. You stay signed in on this page and your edits stay here.'
            : unavailable
              ? 'This action needs a recent confirmation, but this session cannot confirm in place. Cancel to leave the action undone. If this keeps happening, contact your administrator.'
              : 'This action is sensitive, so it needs a recent sign-in. Your identity provider opens in a small window: sign in there and this action will carry on. You stay signed in here and nothing you have entered is lost.'}
        </p>
        {failure !== '' || readFailed ? (
          <p className="text-fail" role="alert" data-testid="step-up-failure">
            {readFailed ? elevationUnreadMessage : failure}
          </p>
        ) : null}
        {state.open && cancellation !== 'cancelled' ? (
          <p role="status">{settlementMessage}</p>
        ) : null}
      </Dialog>
    </>
  )
}
