import { observeRequest } from './console-observation.ts'

// In-place step-up (issue 1550). Sensitive operations (secret reveals,
// destructive device actions, role changes, trust anchors) need a step-up
// proof inside the server's freshness window; routine work never does. When a
// request is refused with 403 "step-up-required", the console asks the user to
// confirm in place with the identity provider,
// refreshes this same session, and sends the original request again, so a form
// is never lost and nobody is signed out.

export const stepUpRequiredCode = 'step-up-required'
const stepUpPathPrefix = '/api/v1/session/step-up/'

/** The text shown next to a control when a step-up was declined or failed. */
export const stepUpRecoveryMessage =
  'This action needs a recent sign-in. Choose it again and confirm with your identity provider when asked. Nothing was changed.'

/** Resolves whether this session was stepped up, without seeing the request. */
export type StepUpConfirm = () => Promise<boolean>

type FetchFunction = typeof fetch

/** Whether a response is the server's distinct step-up refusal. */
export async function isStepUpRefusal(response: Response): Promise<boolean> {
  if (response.status !== 403) return false
  if (
    !(response.headers.get('Content-Type') ?? '').startsWith('application/json')
  )
    return false
  try {
    const body: unknown = await response.clone().json()
    return (
      body !== null &&
      typeof body === 'object' &&
      !Array.isArray(body) &&
      (body as Record<string, unknown>).error === stepUpRequiredCode
    )
  } catch {
    return false
  }
}

function requestPath(input: RequestInfo | URL, origin: string): string | null {
  try {
    const url = new URL(
      typeof input === 'string' || input instanceof URL ? input : input.url,
      origin,
    )
    return url.origin === origin ? url.pathname : null
  } catch {
    return null
  }
}

/**
 * Wraps fetch so a same-origin console API request refused with
 * step-up-required is confirmed in place and retried once with the same
 * method, headers (Idempotency-Key and CSRF included) and body. A declined or
 * failed confirmation hands the original refusal back to the caller, which
 * shows it next to the control. Routine concurrent refusals may share a
 * prompt. Issuing or rotating a token can only replay from its own prompt.
 */
export function createStepUpFetch(
  base: FetchFunction,
  confirm: StepUpConfirm,
  origin: string,
): FetchFunction {
  let pending: {
    readonly exclusive: boolean
    readonly result: Promise<boolean>
  } | null = null
  const confirmOnce = (exclusive: boolean): Promise<boolean> => {
    if (pending !== null)
      return exclusive || pending.exclusive
        ? Promise.resolve(false)
        : pending.result
    const result = confirm()
      .catch(() => false)
      .finally(() => {
        pending = null
      })
    pending = { exclusive, result }
    return result
  }
  return async (input, init) => {
    const path = requestPath(input, origin)
    if (
      path === null ||
      !path.startsWith('/api/') ||
      path === '/api/v1/session/step-up' ||
      path.startsWith(stepUpPathPrefix)
    )
      return base(input, init)
    // Keep the replayable copy local to this fetch, not in the shared prompt.
    const replay = new Request(input, init)
    const send = async (request: Request) => {
      const finish = observeRequest(
        path,
        request.method,
        request.headers.get('X-BrewMDM-Background') === '1',
      )
      if (!finish) return base(request)
      try {
        const result = await base(request)
        finish(result)
        return result
      } catch (error) {
        if (!request.signal.aborted) finish()
        throw error
      }
    }
    const response = await send(replay.clone())
    if (!(await isStepUpRefusal(response))) return response
    const issuesToken =
      replay.method === 'POST' &&
      /^\/api\/v1\/access\/api-tokens(?:\/[^/]+\/rotate)?$/u.test(path)
    if (!(await confirmOnce(issuesToken))) return response
    return send(replay)
  }
}

export interface ManualStepUpIntent {
  readonly windowSeconds: number
  /** False once the browser session that offered Elevate is no longer current. */
  readonly isCurrent: () => boolean
  readonly onCancel: () => void
}

/** One prompt at a time, rendered by the StepUpPrompt component. */
export interface StepUpPromptState {
  readonly open: boolean
  readonly manual: ManualStepUpIntent | null
  /**
   * Which prompt this is. Every prompt the controller opens gets a new
   * generation, and a ceremony started for one generation can settle only
   * that prompt (issue 1658).
   */
  readonly generation: number
}

type Listener = (state: StepUpPromptState) => void

export interface StepUpPromptController {
  readonly confirm: StepUpConfirm
  /** Opens a prompt without a replay waiter. Never replaces an open prompt. */
  readonly openManual: (intent: ManualStepUpIntent) => number | null
  /** Disposes this session's manual prompt and any notices it left behind. */
  readonly discardManual: (generation: number) => void
  readonly subscribe: (listener: Listener) => () => void
  readonly state: () => StepUpPromptState
  /**
   * The prompt of this generation finished: true when the session was stepped
   * up. A generation that is no longer the open prompt (it was cancelled or
   * replaced) settles nothing, and the answer is false.
   */
  readonly settle: (generation: number, steppedUp: boolean) => boolean
}

export function createStepUpPromptController(): StepUpPromptController {
  let resolve: ((steppedUp: boolean) => void) | null = null
  let current: StepUpPromptState = { open: false, generation: 0, manual: null }
  const listeners = new Set<Listener>()
  const publish = (next: StepUpPromptState) => {
    current = next
    for (const listener of listeners) listener(current)
  }
  return {
    openManual(intent) {
      if (current.open || !intent.isCurrent()) return null
      const generation = current.generation + 1
      publish({ open: true, generation, manual: intent })
      return generation
    },
    discardManual(generation) {
      if (
        current.generation !== generation ||
        (current.open && current.manual === null)
      )
        return
      publish({ open: false, generation: generation + 1, manual: null })
    },
    confirm() {
      // A refused write cannot join a manual ceremony or be replayed by it.
      if (current.manual !== null) return Promise.resolve(false)
      if (resolve !== null) resolve(false)
      return new Promise<boolean>((done) => {
        resolve = done
        publish({
          open: true,
          generation: current.generation + 1,
          manual: null,
        })
      })
    },
    subscribe(listener) {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    state: () => current,
    settle(generation, steppedUp) {
      if (!current.open || generation !== current.generation) return false
      const done = resolve
      resolve = null
      publish({ open: false, generation, manual: null })
      done?.(steppedUp)
      return true
    },
  }
}

const stepUpCeremonyFailedMessage =
  'The confirmation could not be completed. Try again, or cancel to leave the action undone.'

/** What one confirmation ceremony (the identity provider) ended with. */
export type StepUpCeremonyOutcome =
  | { readonly kind: 'confirmed' }
  | { readonly kind: 'failed'; readonly message: string }

/**
 * Runs one confirmation ceremony for the prompt open now, bound to that
 * prompt's generation (issue 1658). A confirmed ceremony settles that prompt
 * only. If the prompt was cancelled or replaced while the ceremony was still
 * pending, its outcome, success or failure, is ignored: it resolves null and
 * settles nothing, so a late result never confirms a later prompt and its
 * request is never sent again unconfirmed. A ceremony that throws counts as
 * a failure with a general message.
 */
export async function runBoundStepUpCeremony(
  controller: Pick<StepUpPromptController, 'state' | 'settle'>,
  ceremony: () => Promise<StepUpCeremonyOutcome>,
): Promise<StepUpCeremonyOutcome | null> {
  const { open, generation, manual } = controller.state()
  if (!open || manual?.isCurrent() === false) return null
  let outcome: StepUpCeremonyOutcome
  try {
    outcome = await ceremony()
  } catch {
    outcome = { kind: 'failed', message: stepUpCeremonyFailedMessage }
  }
  const now = controller.state()
  if (
    !now.open ||
    now.generation !== generation ||
    manual?.isCurrent() === false
  )
    return null
  if (outcome.kind === 'confirmed') controller.settle(generation, true)
  return outcome
}

/** The shared controller the console installs at start-up. */
export const stepUpPrompt = createStepUpPromptController()

let installed = false

/** Installs the step-up fetch on window once, before the console renders. */
export function installStepUpFetch(
  target: { fetch: FetchFunction; location: { origin: string } } = window,
  controller: StepUpPromptController = stepUpPrompt,
): void {
  if (installed) return
  installed = true
  const base = target.fetch.bind(target)
  target.fetch = createStepUpFetch(
    base,
    controller.confirm,
    target.location.origin,
  )
}
