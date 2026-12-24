import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type EnrollmentQueueItem = {
  readonly claimId: string
  readonly keyFingerprint: string
  readonly proposedDeviceName: string
  readonly proposedPlacement: string | null
  readonly state: 'proof-verified' | 'blocked'
  readonly refusalReason: 'active-name-conflict' | null
  readonly refusedAt: string | null
  readonly createdAt: string
  readonly expiresAt: string
}
export type AgentEnrollmentMode =
  'interactive' | 'pre-authorisation-required' | 'pre-authorisation-unavailable'

export type ReaderChoice = {
  selection: string
  name: string
  serial: string
  enrolment: string
  generation: string
  profile: string
  apply: string
}
export type ReaderConfirmation = {
  claim: string
  name: string
  occurrence: string
  active: boolean
}

export type EnrollmentQueuePage = {
  readonly readerChoices?: readonly ReaderChoice[]
  readonly readerConfirmations?: readonly ReaderConfirmation[]
  // More suggested Macs follow; pass it alone as choiceCursor.
  readonly nextChoiceCursor?: string
  // More confirmed matches follow; pass it alone as confirmationCursor.
  readonly nextConfirmationCursor?: string
  readonly items: readonly EnrollmentQueueItem[]
  readonly nextCursor: string | null
  readonly agentEnrollmentMode?: AgentEnrollmentMode
}
export type EnrollmentQueueSort =
  'proposedDeviceName' | 'createdAt' | 'expiresAt'
export type EnrollmentQueueQuery = {
  readonly search?: string
  readonly placement?: string
  readonly sort?: EnrollmentQueueSort
  readonly direction?: 'asc' | 'desc'
  readonly cursor?: string
  // Reads the next page of confirmed matches alone, with no claim query.
  readonly confirmationCursor?: string
  // Reads the next page of suggested Macs alone, with no claim query.
  readonly choiceCursor?: string
}

export function createEnrollmentQueueApi(
  options: { fetch?: typeof fetch; cookies?: () => string } = {},
) {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  return {
    async list(
      query: EnrollmentQueueQuery = {},
      options?: ConsoleReadOptions,
    ): Promise<EnrollmentQueuePage> {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
      const parameters = new URLSearchParams()
      const standalone =
        query.confirmationCursor !== undefined ||
        query.choiceCursor !== undefined
      if (query.confirmationCursor !== undefined)
        parameters.set('confirmationCursor', query.confirmationCursor)
      else if (query.choiceCursor !== undefined)
        parameters.set('choiceCursor', query.choiceCursor)
      else if (query.search !== undefined && query.search !== '')
        parameters.set('search', query.search)
      if (!standalone) {
        if (query.placement !== undefined && query.placement !== '')
          parameters.set('placement', query.placement)
        if (query.sort !== undefined) parameters.set('sort', query.sort)
        if (query.direction !== undefined)
          parameters.set('direction', query.direction)
        if (query.cursor !== undefined) parameters.set('cursor', query.cursor)
      }
      let response: Response
      try {
        response = await requestFetch(
          `/api/v1/device-enrollment/claims?${parameters.toString()}`,
          {
            credentials: 'same-origin',
            redirect: 'error',
            headers: {
              'X-CSRF-Token': csrf,
              ...consolePollHeaders(options?.background),
            },
          },
        )
      } catch (error) {
        const failure = ConsoleAPIError.fromTransportFailure(error)
        if (failure === null) throw error
        throw failure
      }
      if (response.status !== 200)
        throw await ConsoleAPIError.fromHTTPResponse(response)
      try {
        const page = parseEnrollmentQueuePage(await response.json())
        const mode = response.headers.get('BrewMDM-Agent-Enrolment-Mode')
        return mode === 'interactive' ||
          mode === 'pre-authorisation-required' ||
          mode === 'pre-authorisation-unavailable'
          ? { ...page, agentEnrollmentMode: mode }
          : page
      } catch (error) {
        if (error instanceof ConsoleAPIError) throw error
        throw ConsoleAPIError.invalidResponse()
      }
    },
  }
}

function parseEnrollmentQueuePage(value: unknown): EnrollmentQueuePage {
  if (
    !isRecord(value) ||
    !exactKeys(value, [
      'items',
      'nextCursor',
      ...[
        'readerChoices',
        'readerConfirmations',
        'nextChoiceCursor',
        'nextConfirmationCursor',
      ].filter((key) => Object.hasOwn(value, key)),
    ]) ||
    (value.readerChoices !== undefined &&
      !Array.isArray(value.readerChoices)) ||
    (value.readerConfirmations !== undefined &&
      !Array.isArray(value.readerConfirmations)) ||
    (value.nextChoiceCursor !== undefined &&
      (typeof value.nextChoiceCursor !== 'string' ||
        value.nextChoiceCursor === '')) ||
    (value.nextConfirmationCursor !== undefined &&
      (typeof value.nextConfirmationCursor !== 'string' ||
        value.nextConfirmationCursor === '')) ||
    !Array.isArray(value.items) ||
    !(
      value.nextCursor === null ||
      (typeof value.nextCursor === 'string' && value.nextCursor !== '')
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    ...(value.readerChoices === undefined
      ? {}
      : { readerChoices: value.readerChoices.map(parseReaderChoice) }),
    ...(value.readerConfirmations === undefined
      ? {}
      : {
          readerConfirmations: value.readerConfirmations.map(
            parseReaderConfirmation,
          ),
        }),
    ...(typeof value.nextChoiceCursor === 'string'
      ? { nextChoiceCursor: value.nextChoiceCursor }
      : {}),
    ...(typeof value.nextConfirmationCursor === 'string'
      ? { nextConfirmationCursor: value.nextConfirmationCursor }
      : {}),
    items: value.items.map(parseEnrollmentQueueItem),
    nextCursor: value.nextCursor,
  }
}

function parseReaderChoice(value: unknown): ReaderChoice {
  if (
    !exactKeys(value, [
      'selection',
      'name',
      'serial',
      'enrolment',
      'generation',
      'profile',
      'apply',
    ]) ||
    typeof value.selection !== 'string' ||
    !/^[0-9a-f]{64}$/u.test(value.selection) ||
    typeof value.name !== 'string' ||
    typeof value.serial !== 'string' ||
    typeof value.profile !== 'string' ||
    !isUUID(value.enrolment) ||
    !isUUID(value.generation) ||
    !isUUID(value.apply)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    selection: value.selection,
    name: value.name,
    serial: value.serial,
    enrolment: value.enrolment,
    generation: value.generation,
    profile: value.profile,
    apply: value.apply,
  }
}
function parseReaderConfirmation(value: unknown): ReaderConfirmation {
  if (
    !exactKeys(value, ['claim', 'name', 'occurrence', 'active']) ||
    !isUUID(value.claim) ||
    typeof value.name !== 'string' ||
    !isUUID(value.occurrence) ||
    typeof value.active !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    claim: value.claim,
    name: value.name,
    occurrence: value.occurrence,
    active: value.active,
  }
}

function parseEnrollmentQueueItem(value: unknown): EnrollmentQueueItem {
  if (
    !exactKeys(value, [
      'claimId',
      'keyFingerprint',
      'proposedDeviceName',
      'proposedPlacement',
      'state',
      'refusalReason',
      'refusedAt',
      'createdAt',
      'expiresAt',
    ]) ||
    !isUUID(value.claimId) ||
    typeof value.keyFingerprint !== 'string' ||
    value.keyFingerprint === '' ||
    typeof value.proposedDeviceName !== 'string' ||
    value.proposedDeviceName === '' ||
    !(
      value.proposedPlacement === null ||
      typeof value.proposedPlacement === 'string'
    ) ||
    (value.state !== 'proof-verified' && value.state !== 'blocked') ||
    !(
      value.refusalReason === null ||
      value.refusalReason === 'active-name-conflict'
    ) ||
    !(value.refusedAt === null || isTimestamp(value.refusedAt)) ||
    (value.state === 'proof-verified' &&
      (value.refusalReason !== null || value.refusedAt !== null)) ||
    (value.state === 'blocked' &&
      (value.refusalReason !== 'active-name-conflict' ||
        value.refusedAt === null)) ||
    !isTimestamp(value.createdAt) ||
    !isTimestamp(value.expiresAt)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    claimId: value.claimId,
    keyFingerprint: value.keyFingerprint,
    proposedDeviceName: value.proposedDeviceName,
    proposedPlacement: value.proposedPlacement,
    state: value.state,
    refusalReason: value.refusalReason,
    refusedAt: value.refusedAt,
    createdAt: value.createdAt,
    expiresAt: value.expiresAt,
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function exactKeys(
  value: unknown,
  keys: readonly string[],
): value is Record<string, unknown> {
  return (
    isRecord(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key))
  )
}

function isUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
      value,
    )
  )
}

function isTimestamp(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u.test(
      value,
    ) &&
    Number.isFinite(Date.parse(value))
  )
}
