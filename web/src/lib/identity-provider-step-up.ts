// In-place step-up through the identity provider for an SSO session (issue
// 1550 AC6). The console opens the provider in a popup with a fresh
// re-authentication request; the provider returns the popup to
// /step-up/complete, which reports the outcome on a same-origin
// BroadcastChannel and closes. The session, its cookies and the page behind
// the popup are unchanged. If the browser blocks it, the console keeps the
// action open so the user can allow pop-ups and retry.

export const stepUpChannelName = 'brewmdm-step-up'
const stepUpWindowName = 'brewmdm-step-up'
export const stepUpCompletePath = '/step-up/complete'
const startPath = '/api/v1/session/step-up/identity-provider/start'
const cancelPath = '/api/v1/session/step-up/identity-provider/cancel'

export function stepUpPopupName(nonce: string): string {
  return `${stepUpWindowName}-${nonce}`
}

export type IdentityProviderOutcome =
  'confirmed' | 'auth-time-missing' | 'cancelled' | 'failed'

export type IdentityProviderAttemptOutcome =
  IdentityProviderOutcome | 'popup-blocked' | 'timed-out' | 'window-closed'

/**
 * The message /step-up/complete posts on the step-up channel: the outcome and
 * the nonce of the attempt it belongs to, as the server echoed it.
 */
export interface StepUpChannelMessage {
  readonly type: 'brewmdm-step-up'
  readonly result: IdentityProviderOutcome
  readonly nonce: string | null
}

export function stepUpChannelMessage(
  result: IdentityProviderOutcome,
  nonce: string | null,
): StepUpChannelMessage {
  return { type: 'brewmdm-step-up', result, nonce }
}

/**
 * The outcome a channel message carries for the attempt with this nonce, or
 * null when the message is not a step-up outcome or belongs to another
 * attempt (for example another tab's popup). Every console tab hears the
 * channel, so only the originating attempt's nonce counts.
 */
export function channelOutcomeFor(
  data: unknown,
  nonce: string,
): IdentityProviderOutcome | null {
  if (data === null || typeof data !== 'object') return null
  const record = data as Record<string, unknown>
  if (record.type !== 'brewmdm-step-up' || record.nonce !== nonce) return null
  return parseOutcome(record.result)
}

export function parseOutcome(value: unknown): IdentityProviderOutcome {
  return value === 'confirmed' ||
    value === 'auth-time-missing' ||
    value === 'cancelled'
    ? value
    : 'failed'
}

export function identityProviderOutcomeMessage(
  outcome: IdentityProviderAttemptOutcome,
): string {
  switch (outcome) {
    case 'confirmed':
      return ''
    case 'popup-blocked':
      return 'Your browser blocked the sign-in window. Allow pop-ups for this console, then try again here. Your changes are still on this page.'
    case 'auth-time-missing':
      return 'Your identity provider did not say when you last signed in, so BrewMDM cannot confirm a recent sign-in. Ask an administrator to have the provider include the auth_time claim.'
    case 'cancelled':
      return 'Your identity provider cancelled or refused the sign-in. You can try again here.'
    case 'timed-out':
      return 'The sign-in window timed out. Try again to open a new one.'
    case 'window-closed':
      return 'The sign-in window closed before reaching your identity provider. Try again to open a new one.'
    case 'failed':
      return 'A recent sign-in could not be confirmed for this account. You can try again here.'
  }
}

/** A 24-character base64url random value. */
export function randomReturnNonce(
  random: (bytes: Uint8Array<ArrayBuffer>) => Uint8Array<ArrayBuffer> = (
    bytes,
  ) => crypto.getRandomValues(bytes),
): string {
  const bytes = random(new Uint8Array(18))
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_')
}

export interface IdentityProviderEnvironment {
  readonly openPopup: (nonce: string) => Window | null
  readonly channel: () => {
    onmessage: ((event: MessageEvent) => void) | null
    close: () => void
  }
  readonly nonce: () => string
  readonly timeoutMs: number
}

export function browserIdentityProviderEnvironment(
  timeoutMs: number,
): IdentityProviderEnvironment {
  return {
    openPopup: (nonce) =>
      window.open(
        'about:blank',
        stepUpPopupName(nonce),
        'popup,width=520,height=680',
      ),
    channel: () => new BroadcastChannel(stepUpChannelName),
    nonce: () => randomReturnNonce(),
    timeoutMs,
  }
}

type FetchFunction = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>

interface IdentityProviderStart {
  readonly authorizationUrl: string
  readonly attemptRef: string
}

/** Asks the server to begin a step-up and answers that attempt's browser data. */
export async function startIdentityProviderStepUp(
  fetcher: FetchFunction,
  csrf: string,
  returnNonce: string,
): Promise<IdentityProviderStart> {
  const response = await fetcher(startPath, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    credentials: 'same-origin',
    body: JSON.stringify({ returnNonce }),
  })
  if (!response.ok) throw new Error(`step-up start ${response.status}`)
  const body: unknown = await response.json()
  const record =
    body !== null && typeof body === 'object' && !Array.isArray(body)
      ? (body as Record<string, unknown>)
      : {}
  const { authorizationUrl, attemptRef } = record
  if (
    typeof authorizationUrl !== 'string' ||
    !authorizationUrl.startsWith('https://') ||
    typeof attemptRef !== 'string' ||
    !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(attemptRef)
  )
    throw new Error('invalid step-up start')
  return { authorizationUrl, attemptRef }
}

export type IdentityProviderCancellation =
  'cancelled' | 'already-settled' | 'unconfirmed'

interface CeremonyCancellation {
  readonly signal: AbortSignal
  readonly settle: (attemptRef: string) => Promise<IdentityProviderCancellation>
  readonly report: (outcome: IdentityProviderCancellation) => void
}

/** Cancels only the referenced attempt using this browser session's CSRF pair. */
export async function cancelIdentityProviderStepUp(
  fetcher: FetchFunction,
  csrf: string,
  attemptRef: string,
  signal: AbortSignal,
): Promise<IdentityProviderCancellation> {
  try {
    const response = await fetcher(cancelPath, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      credentials: 'same-origin',
      body: JSON.stringify({ attemptRef }),
      signal,
    })
    if (!response.ok) return 'unconfirmed'
    const body: unknown = await response.json()
    if (
      body !== null &&
      typeof body === 'object' &&
      'outcome' in body &&
      (body.outcome === 'cancelled' || body.outcome === 'already-settled')
    )
      return body.outcome
  } catch {
    // The request may have settled even if its response did not arrive.
  }
  return 'unconfirmed'
}

function closePopup(popup: Window) {
  try {
    popup.close()
  } catch {
    // Opener isolation can sever the handle after the provider navigation.
  }
}

/**
 * Runs one identity-provider step-up. The popup is opened before the first
 * await so a click still counts as the user's gesture. If the popup cannot
 * open, do not create a provider attempt or leave the page.
 */
export async function stepUpWithIdentityProvider(
  start: (returnNonce: string) => Promise<IdentityProviderStart>,
  environment: IdentityProviderEnvironment,
  cancellation?: CeremonyCancellation,
): Promise<IdentityProviderAttemptOutcome> {
  if (cancellation?.signal.aborted) return 'cancelled'
  const nonce = environment.nonce()
  const opened = environment.openPopup(nonce)
  if (opened === null) return 'popup-blocked'
  const popup: Window = opened
  return await new Promise<IdentityProviderAttemptOutcome>((resolve) => {
    let attemptRef: string | undefined
    let channel: ReturnType<IdentityProviderEnvironment['channel']> | undefined
    const ceremony: {
      phase: 'waiting' | 'unconfirmed' | 'abandoned' | 'finished'
    } = { phase: 'waiting' }
    const deadline = Date.now() + environment.timeoutMs
    const timer = setTimeout(() => abandon('timed-out'), environment.timeoutMs)

    function finishBrowser(outcome: IdentityProviderAttemptOutcome) {
      clearTimeout(timer)
      if (channel !== undefined) {
        channel.onmessage = null
        channel.close()
      }
      closePopup(popup)
      resolve(outcome)
    }
    function settleCancellation(ref: string) {
      if (cancellation === undefined) return
      void Promise.resolve()
        .then(() => cancellation.settle(ref))
        .then(cancellation.report, () => cancellation.report('unconfirmed'))
    }
    const abort = () => abandon('cancelled')
    function abandon(outcome: IdentityProviderAttemptOutcome) {
      const { phase } = ceremony
      if (phase !== 'waiting' && phase !== 'unconfirmed') return
      ceremony.phase = 'abandoned'
      cancellation?.signal.removeEventListener('abort', abort)
      if (phase === 'waiting') finishBrowser(outcome)
      if (attemptRef === undefined) cancellation?.report('unconfirmed')
      else settleCancellation(attemptRef)
    }
    cancellation?.signal.addEventListener('abort', abort, { once: true })

    // Do not abort the start request: if its reply arrives after Cancel it
    // provides the exact attempt to settle, but must never navigate the popup.
    void (async () => {
      try {
        const started = await start(nonce)
        attemptRef = started.attemptRef
        if (ceremony.phase === 'abandoned') {
          settleCancellation(attemptRef)
          return
        }
        if (Date.now() >= deadline) {
          abandon('timed-out')
          return
        }
        if (popup.closed) {
          abandon('window-closed')
          return
        }
        channel = environment.channel()
        channel.onmessage = (event) => {
          const outcome = channelOutcomeFor(event.data, nonce)
          if (ceremony.phase !== 'waiting' || outcome === null) return
          if (Date.now() >= deadline) {
            abandon('timed-out')
            return
          }
          if (outcome === 'confirmed') {
            ceremony.phase = 'finished'
            cancellation?.signal.removeEventListener('abort', abort)
          } else {
            // A browser result can end the popup without settling the attempt.
            // Keep its reference for Cancel or for abandoning it before a retry.
            ceremony.phase = 'unconfirmed'
          }
          finishBrowser(outcome)
        }
        popup.location.href = started.authorizationUrl
      } catch {
        if (ceremony.phase === 'abandoned') {
          cancellation?.report('unconfirmed')
        } else if (ceremony.phase === 'waiting') {
          // A lost or malformed start reply can leave an attempt on the server.
          abandon(Date.now() >= deadline ? 'timed-out' : 'failed')
        }
      }
    })()
  })
}
