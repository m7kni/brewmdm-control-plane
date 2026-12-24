import { ConsoleAPIError, toConsoleAPIError } from '../../lib/console-api-error'
import { stepUpRecoveryMessage, stepUpRequiredCode } from '../../lib/step-up'
import { readCSRFCookie } from '../../lib/csrf-cookie'

/**
 * A device group's automatic agent rollout setting. A group that never saved
 * one is off at revision 0, which the first save must name.
 */
export interface AgentRollout {
  readonly groupId: string
  readonly enabled: boolean
  readonly targetGroupId: string | null
  readonly targetGroupName: string | null
  readonly revision: number
  readonly updatedAt: string | null
  readonly install: { readonly homebrewInstallerApproved: boolean }
}

export interface AgentRolloutChange extends AgentRollout {
  readonly changed: boolean
}

const deliveryStates = ['queued', 'delivered', 'enrolled', 'closed'] as const

const closeReasons = [
  'expired',
  'incomplete',
  'carrier-refused',
  'policy-off',
  'policy-changed',
  'left-group',
  'enrolment-ended',
  'generation-rotated',
  'already-enrolled',
  'device-mismatch',
  'placement-refused',
] as const

type DeliveryState = (typeof deliveryStates)[number]
type CloseReason = (typeof closeReasons)[number]

const waitingRequests = ['serial-number', 'device-name'] as const

type WaitingRequest = (typeof waitingRequests)[number]

/** One automatic enrolment of an agent on a Mac. It never holds a token. */
export interface AgentRolloutDelivery {
  readonly id: string
  readonly enrolmentId: string
  readonly deviceName: string | null
  readonly attempt: number
  readonly state: DeliveryState
  readonly closeReason: CloseReason | null
  readonly contested: boolean
  /** How a waiting approval request names this Mac, if one does. */
  readonly waitingRequest: WaitingRequest | null
  readonly retryAvailable: boolean
  readonly endpointId: string | null
  readonly createdAt: string
  readonly settledAt: string | null
}

export interface AgentRolloutDeliveryPage {
  readonly items: readonly AgentRolloutDelivery[]
  readonly nextCursor: string | null
}

type AgentRolloutOptions = {
  readonly fetch?: typeof fetch
  readonly cookies?: () => string
}

const uuidPattern = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u

function csrfToken(cookies: string): string {
  const csrf = readCSRFCookie(cookies)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  return csrf
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function parseRollout(value: unknown, groupId: string): AgentRollout {
  if (!record(value)) throw ConsoleAPIError.invalidResponse()
  const { enabled, revision, updatedAt, targetGroupId, targetGroupName } = value
  const install = value.install
  if (!record(install)) throw ConsoleAPIError.invalidResponse()
  const homebrewInstallerApproved = install.homebrewInstallerApproved
  if (
    value.groupId !== groupId ||
    typeof enabled !== 'boolean' ||
    typeof revision !== 'number' ||
    !Number.isSafeInteger(revision) ||
    revision < 0 ||
    typeof homebrewInstallerApproved !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  // A setting never saved is at revision 0 and has no change time.
  if (updatedAt !== null && typeof updatedAt !== 'string')
    throw ConsoleAPIError.invalidResponse()
  if ((updatedAt === null) !== (revision === 0))
    throw ConsoleAPIError.invalidResponse()
  // On names its target; off names none.
  if (!enabled) {
    if (targetGroupId !== null || targetGroupName !== null)
      throw ConsoleAPIError.invalidResponse()
    return {
      groupId,
      enabled: false,
      targetGroupId: null,
      targetGroupName: null,
      revision,
      updatedAt,
      install: { homebrewInstallerApproved },
    }
  }
  if (
    typeof targetGroupId !== 'string' ||
    !uuidPattern.test(targetGroupId) ||
    typeof targetGroupName !== 'string' ||
    targetGroupName === ''
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    groupId,
    enabled: true,
    targetGroupId,
    targetGroupName,
    revision,
    updatedAt,
    install: { homebrewInstallerApproved },
  }
}

function nullableText(value: unknown): value is string | null {
  return value === null || (typeof value === 'string' && value !== '')
}

function parseDelivery(value: unknown): AgentRolloutDelivery {
  if (!record(value)) throw ConsoleAPIError.invalidResponse()
  const state = deliveryStates.find((known) => known === value.state)
  const closeReason =
    value.closeReason === null
      ? null
      : closeReasons.find((known) => known === value.closeReason)
  const { id, enrolmentId, deviceName, attempt, contested, retryAvailable } =
    value
  const { endpointId, createdAt, settledAt } = value
  const waitingRequest =
    value.waitingRequest === null
      ? null
      : waitingRequests.find((known) => known === value.waitingRequest)
  if (
    typeof id !== 'string' ||
    !uuidPattern.test(id) ||
    typeof enrolmentId !== 'string' ||
    !uuidPattern.test(enrolmentId) ||
    !nullableText(deviceName) ||
    typeof attempt !== 'number' ||
    !Number.isSafeInteger(attempt) ||
    attempt < 1 ||
    state === undefined ||
    closeReason === undefined ||
    (closeReason !== null) !== (state === 'closed') ||
    typeof contested !== 'boolean' ||
    waitingRequest === undefined ||
    typeof retryAvailable !== 'boolean' ||
    !nullableText(endpointId) ||
    typeof createdAt !== 'string' ||
    !nullableText(settledAt)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    id,
    enrolmentId,
    deviceName,
    attempt,
    state,
    closeReason,
    contested,
    waitingRequest,
    retryAvailable,
    endpointId,
    createdAt,
    settledAt,
  }
}

export function createAgentRolloutApi(options: AgentRolloutOptions = {}) {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  async function call(
    method: 'GET' | 'PUT' | 'POST',
    path: string,
    accepted: number,
    body?: string,
    signal?: AbortSignal,
  ): Promise<unknown> {
    const csrf = csrfToken(cookies())
    let response: Response
    try {
      response = await request(path, {
        method,
        body,
        signal,
        headers:
          body === undefined
            ? { 'X-CSRF-Token': csrf }
            : { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
      })
    } catch (error) {
      throw (
        ConsoleAPIError.fromTransportFailure(error) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (response.status !== accepted)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return (await response.json()) as unknown
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  function send(
    groupId: string,
    body?: string,
    signal?: AbortSignal,
  ): Promise<unknown> {
    if (!uuidPattern.test(groupId)) throw ConsoleAPIError.invalidResponse()
    return call(
      body === undefined ? 'GET' : 'PUT',
      `/api/v1/device-groups/${encodeURIComponent(groupId)}/agent-rollout`,
      200,
      body,
      signal,
    )
  }
  return {
    // The group's automatic enrolments, newest first.
    async deliveries(
      groupId: string,
      signal?: AbortSignal,
      cursor?: string,
    ): Promise<AgentRolloutDeliveryPage> {
      if (!uuidPattern.test(groupId)) throw ConsoleAPIError.invalidResponse()
      const value = await call(
        'GET',
        `/api/v1/device-groups/${encodeURIComponent(groupId)}/agent-rollout/deliveries${cursor === undefined ? '' : '?cursor=' + encodeURIComponent(cursor)}`,
        200,
        undefined,
        signal,
      )
      if (
        !record(value) ||
        !Array.isArray(value.items) ||
        !nullableText(value.nextCursor)
      )
        throw ConsoleAPIError.invalidResponse()
      return {
        items: value.items.map(parseDelivery),
        nextCursor: value.nextCursor,
      }
    },
    // Enrol the agent on one Mac again. The server checks the Mac first.
    async retry(enrolmentId: string): Promise<AgentRolloutDelivery> {
      if (!uuidPattern.test(enrolmentId))
        throw ConsoleAPIError.invalidResponse()
      const delivery = parseDelivery(
        await call(
          'POST',
          `/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/agent-rollout/retry`,
          202,
        ),
      )
      if (delivery.enrolmentId !== enrolmentId)
        throw ConsoleAPIError.invalidResponse()
      return delivery
    },
    async read(groupId: string, signal?: AbortSignal): Promise<AgentRollout> {
      return parseRollout(await send(groupId, undefined, signal), groupId)
    },
    // Turn the rollout on with the group new agents join, or off with null.
    // The revision is the one last read; saving what is already stored
    // changes nothing.
    async save(
      groupId: string,
      targetGroupId: string | null,
      expectedRevision: number,
    ): Promise<AgentRolloutChange> {
      if (
        (targetGroupId !== null && !uuidPattern.test(targetGroupId)) ||
        !Number.isSafeInteger(expectedRevision) ||
        expectedRevision < 0
      )
        throw ConsoleAPIError.invalidResponse()
      const value = await send(
        groupId,
        JSON.stringify({
          enabled: targetGroupId !== null,
          targetGroupId,
          expectedRevision,
        }),
      )
      const changed = record(value) ? value.changed : undefined
      if (typeof changed !== 'boolean') throw ConsoleAPIError.invalidResponse()
      return { ...parseRollout(value, groupId), changed }
    },
  }
}

/** What to tell an Owner whose save was refused. Nothing was changed. */
export function agentRolloutSaveFailureMessage(error: unknown): string {
  const cause = toConsoleAPIError(error)?.cause
  if (cause?.kind !== 'http-status')
    return 'Could not save the setting. Try again.'
  if (cause.code === stepUpRequiredCode) return stepUpRecoveryMessage
  switch (cause.status) {
    case 403:
      return 'Only an Owner can change automatic agent rollout.'
    case 404:
      return 'This group or the chosen group no longer exists. Close this dialog and reload the page.'
    case 409:
      return 'The setting changed after this page loaded. Close this dialog and try again.'
    case 422:
      return 'New agents cannot be added to that group automatically. Choose a static group that no secret is delivered to.'
    default:
      return 'Could not save the setting. Try again.'
  }
}

const closeReasonLabels: Record<CloseReason, string> = {
  expired: 'The agent did not use its token in time',
  incomplete: 'The agent used its token but did not finish enrolling',
  'carrier-refused': 'The Mac did not accept the enrolment profile',
  'policy-off': 'The setting was turned off',
  'policy-changed': 'The setting changed',
  'left-group': 'The Mac left this group',
  'enrolment-ended': 'The Mac’s MDM enrolment ended',
  'generation-rotated': 'The Mac enrolled in MDM again',
  'already-enrolled':
    'An active agent is already linked to this Mac. Retire it to enrol a new one',
  'device-mismatch':
    'The agent did not identify itself as this Mac. It may be on a different Mac, or need updating',
  'placement-refused':
    'New agents can no longer be added to the chosen group automatically',
}

/** Where one automatic enrolment stands, in a sentence. */
export function agentRolloutDeliveryStatus(
  delivery: Pick<AgentRolloutDelivery, 'state' | 'closeReason' | 'contested'>,
): string {
  const status =
    delivery.closeReason !== null
      ? `Not enrolled. ${closeReasonLabels[delivery.closeReason]}.`
      : delivery.state === 'queued'
        ? 'Waiting for the Mac to check in.'
        : delivery.state === 'delivered'
          ? 'Sent to the Mac. Waiting for the agent.'
          : 'Enrolled.'
  return delivery.contested
    ? `${status} A second device also tried to use this token.`
    : status
}

/**
 * Why a token sent to a Mac is going unused, and what to do about it. The
 * server cannot see the Mac's files, so it says what it saw and what that
 * likely means. Null when nothing suggests a cause.
 */
export function agentRolloutUnusedTokenReason(
  delivery: Pick<AgentRolloutDelivery, 'waitingRequest'>,
): { readonly cause: string; readonly remedy: string } | null {
  if (delivery.waitingRequest === null) return null
  const named =
    delivery.waitingRequest === 'serial-number'
      ? 'serial number'
      : 'device name'
  return {
    cause: `The token is unused. A request to approve an agent that gives this Mac’s ${named} is waiting, so the likely cause is that the agent is using a local enrolment file, /private/etc/brewmdm/enrollment.v1.json, which takes priority over the profile. The server cannot see files on the Mac.`,
    remedy:
      'To enrol automatically, remove that file from the Mac, restart the Mac, and select Try again if it is offered. Or approve the waiting request: the agent then enrols outside this setting, so check which groups it joins.',
  }
}

/** What to tell an Owner whose retry was refused. Nothing was started. */
export function agentRolloutRetryFailureMessage(error: unknown): string {
  const cause = toConsoleAPIError(error)?.cause
  if (cause?.kind !== 'http-status')
    return 'Could not start the enrolment. Try again.'
  if (cause.code === stepUpRequiredCode) return stepUpRecoveryMessage
  if (cause.code === 'agent-rollout-in-progress')
    return 'An enrolment is already in progress on this Mac.'
  if (cause.code === 'agent-rollout-not-eligible')
    return 'This Mac cannot be enrolled automatically now. It must be supervised, in a group with this setting on, have the agent installed, and have no active agent linked to it.'
  if (cause.status === 403) return 'Only an Owner can enrol an agent again.'
  if (cause.status === 404) return 'This Mac is no longer enrolled in MDM.'
  return 'Could not start the enrolment. Try again.'
}
