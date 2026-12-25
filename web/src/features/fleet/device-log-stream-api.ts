import endpointLogStreamLimits from '../../../../api/endpoint-log-stream-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { reportUnauthenticated } from '../../lib/session-signal'

export const endpointLogStreamMaximumLifetimeSeconds =
  endpointLogStreamLimits.configurationMaximumLifetimeSeconds
export const endpointLogStreamMaximumQueryWindowSeconds =
  endpointLogStreamLimits.queryMaximumWindowSeconds
export const endpointLogStreamMaximumRecords =
  endpointLogStreamLimits.queryMaximumRecords
export const endpointLogStreamDisableLifetimeSeconds =
  endpointLogStreamLimits.configurationMaximumLifetimeSeconds

export const endpointLogComponents = [
  'daemon',
  'containment',
  'root-helper',
] as const

export const endpointLogEvents = [
  'enrollment-attempt',
  'session-retry-scheduled',
  'policy-reconciliation-attempt',
  'catalogue-query-succeeded',
  'root-helper-request-completed',
  'daemon-started',
  'enrollment-challenge-presented',
  'session-established',
  'policy-converged',
  'inventory-collection-triggered',
  'inventory-published',
  'operation-offer-websocket-received',
  'operation-offer-long-poll-received',
  'operation-offer-long-poll-fallback',
  'operation-started',
  'operation-terminal',
  'catalogue-request-succeeded',
  'self-install-request-succeeded',
  'containment-started',
  'containment-terminal',
  'root-helper-started',
  'device-identity-key-recovered',
  'endpoint-update-trust-lineage',
  'compiled-protocol-revision',
  'enrollment-identity-provider',
  'policy-trust-roots',
  'endpoint-update-assessor',
  'endpoint-update-target',
  'enrollment-refused',
  'policy-reconciliation-refused',
  'convergence-blocked',
  'inventory-collection-failed',
  'inventory-publication-failed',
  'dependency-edges-publication-failed',
  'custom-attribute-publication-failed',
  'catalogue-query-failed',
  'catalogue-request-failed',
  'self-install-request-failed',
  'root-helper-request-refused',
  'endpoint-update-poll-failed',
] as const

export const endpointLogStages = [
  'receipt-drain',
  'terminal-reconcile',
  'session',
  'resolve',
  'staging',
  'staged-read',
  'receipt-read',
  'admission',
  'download',
  'assessment',
  'stage-write',
  'acknowledgement',
  'rollback-authorization',
] as const

export const endpointLogCauses = [
  'concurrent-run',
  'binding-conflict',
  'key-unavailable',
  'enrollment-failed',
  'enrollment-invalid-input',
  'enrollment-terminal',
  'enrollment-retryable-preapproval',
  'enrollment-retryable-completion',
  'enrollment-preapproval-outcome-unknown',
  'enrollment-concurrent-action',
  'session-unavailable',
  'session-transient',
  'session-persistent',
  'session-terminal',
  'unavailable',
  'cancelled',
  'policy-trust-unavailable',
  'policy-authority-changed',
  'state-unavailable',
  'response-rejected',
  'invalid-report',
  'request-too-large',
  'terminal',
  'invalid-catalogue-formula-identities',
  'inventory-command-failed',
  'formula-metadata-command-failed',
  'outdated-command-failed',
  'version-command-failed',
  'invalid-inventory-source',
  'invalid-version-output',
  'invalid-snapshot',
  'denied',
  'conflict',
  'rate-limited',
  'transport-failure',
  'invalid-response',
  'invalid-request',
  'invalid-origin',
  'response-too-large',
  'custody-unavailable',
  'signing-failed',
  'device-identity-acl-refused',
  'persistence',
  'manifest-rejected',
  'manifest-expired',
  'rollback-floor',
  'package-rejected',
  'assessment-rejected',
  'staged-package-conflict',
  'receipt-conflict',
  'rollback-source-absent',
  'invalid-manifest-identifier',
  'manifest-undecodable',
  'trust-root-unknown',
  'signature-mismatch',
  'package-identifier-mismatch',
  'developer-team-mismatch',
  'agent-version-out-of-range',
  'macos-version-out-of-range',
  'rollback-directive-mismatch',
  'unclassified',
] as const

export const endpointLogExactResolveCauses = [
  'resolve-content-type',
  'resolve-content-encoding',
  'resolve-cache-control',
  'resolve-wire-contract',
] as const

export const endpointLogDispositions = [
  'succeeded',
  'failed',
  'cancelled',
  'expired',
  'denied',
  'completed',
  'prelaunch-failed',
  'post-start-failed',
  'report-pending',
  'result-pending',
  'target-denied',
  'predicted-member-denied',
  'executed-contained',
  'executed-with-admitted-divergence',
  'policy-unavailable-or-corrupt',
  'prediction-unavailable-or-ambiguous',
  'pre-state-changed',
  'execution-failed-contained',
  'containment-breach',
  'containment-unknown',
  'available',
  'state-unavailable',
  'required-cask-install-unavailable',
  'operation-failed-closed',
] as const

export type DeviceLogStreamState = 'enabled' | 'disabled'

export type DeviceLogStreamConfiguration =
  | {
      readonly state: 'disabled'
      readonly revision: 0
      readonly issuedAt?: undefined
      readonly expiresAt?: undefined
    }
  | {
      readonly state: DeviceLogStreamState
      readonly revision: number
      readonly issuedAt: string
      readonly expiresAt: string
    }

export interface DeviceLogStreamConfigurationUpdate {
  readonly state: DeviceLogStreamState
  readonly expiresInSeconds: number
  readonly expectedRevision: number
}

export interface DeviceLogStreamQuery {
  readonly from: string
  readonly to: string
  readonly component?: string
  readonly event?: string
  readonly stage?: string
  readonly cause?: string
  readonly disposition?: string
}

export interface DeviceLogStreamRecord {
  readonly deviceId: string
  readonly occurredAt: string
  readonly component: string
  readonly event: string
  readonly stage?: string
  readonly cause?: string
  readonly disposition?: string
}

export interface DeviceLogStreamQueryResult {
  readonly records: readonly DeviceLogStreamRecord[]
  readonly truncated: boolean
}

export interface DeviceLogStreamClient {
  getConfiguration(deviceId: string): Promise<DeviceLogStreamConfiguration>
  setConfiguration(
    deviceId: string,
    input: DeviceLogStreamConfigurationUpdate,
  ): Promise<DeviceLogStreamConfiguration>
  queryRecords(
    deviceId: string,
    query: DeviceLogStreamQuery,
  ): Promise<DeviceLogStreamQueryResult>
}

export function isExactResolveCause(cause: string): boolean {
  return (endpointLogExactResolveCauses as readonly string[]).includes(cause)
}

export function createDeviceLogStreamClient(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
    readonly unauthenticated?: () => void
  } = {},
): DeviceLogStreamClient {
  const requestFetch =
    options.fetch ?? ((input, init) => globalThis.fetch(input, init))
  const cookies = options.cookies ?? (() => document.cookie)
  const unauthenticated = options.unauthenticated ?? reportUnauthenticated

  async function send<T>(
    path: string,
    init: {
      readonly method: 'GET' | 'PUT'
      readonly body?: DeviceLogStreamConfigurationUpdate
    },
    parse: (value: unknown) => T,
  ): Promise<T> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) {
      unauthenticated()
      throw ConsoleAPIError.fromHTTPStatus(401)
    }
    const headers = new Headers({ 'X-CSRF-Token': csrf })
    if (init.method === 'PUT') {
      headers.set('Content-Type', 'application/json')
    }
    let response: Response
    try {
      response = await requestFetch(path, {
        method: init.method,
        credentials: 'same-origin',
        mode: 'cors',
        redirect: 'error',
        cache: 'no-store',
        headers,
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
      })
    } catch (error) {
      throw (
        ConsoleAPIError.fromTransportFailure(error) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (!response.ok) {
      if (response.status === 401) unauthenticated()
      throw await ConsoleAPIError.fromHTTPResponse(response)
    }
    let decoded: unknown
    try {
      decoded = (await response.json()) as unknown
    } catch {
      throw ConsoleAPIError.invalidResponse(
        response.headers.get('X-Request-ID'),
      )
    }
    return parse(decoded)
  }

  const base = (deviceId: string) =>
    `/api/v1/devices/${encodeURIComponent(deviceId)}/endpoint-log-stream`

  return {
    getConfiguration(deviceId) {
      return send(
        base(deviceId),
        { method: 'GET' },
        parseDeviceLogStreamConfigurationResponse,
      )
    },
    setConfiguration(deviceId, input) {
      if (
        (input.state !== 'enabled' && input.state !== 'disabled') ||
        !Number.isSafeInteger(input.expiresInSeconds) ||
        input.expiresInSeconds < 1 ||
        input.expiresInSeconds > endpointLogStreamMaximumLifetimeSeconds ||
        !Number.isSafeInteger(input.expectedRevision) ||
        input.expectedRevision < 0
      ) {
        throw ConsoleAPIError.invalidResponse()
      }
      return send(
        base(deviceId),
        { method: 'PUT', body: input },
        parseDeviceLogStreamConfigurationResponse,
      )
    },
    queryRecords(deviceId, query) {
      const parameters = new URLSearchParams({
        from: query.from,
        to: query.to,
      })
      for (const [key, value] of [
        ['component', query.component],
        ['event', query.event],
        ['stage', query.stage],
        ['cause', query.cause],
        ['disposition', query.disposition],
      ] as const) {
        if (value !== undefined && value !== '') {
          parameters.set(key, value)
        }
      }
      return send(
        `${base(deviceId)}/records?${parameters.toString()}`,
        { method: 'GET' },
        (value) => parseDeviceLogStreamQueryResponse(value, deviceId),
      )
    },
  }
}

export function parseDeviceLogStreamConfigurationResponse(
  value: unknown,
): DeviceLogStreamConfiguration {
  const outer = exactRecord(value, ['configuration'])
  const raw = asRecord(outer.configuration)
  const revision = raw.revision
  if (!Number.isSafeInteger(revision) || (revision as number) < 0) {
    throw ConsoleAPIError.invalidResponse()
  }
  if (revision === 0) {
    const config = exactRecord(raw, ['state', 'revision'])
    if (config.state !== 'disabled') throw ConsoleAPIError.invalidResponse()
    return { state: 'disabled', revision: 0 }
  }
  const config = exactRecord(raw, [
    'state',
    'issuedAt',
    'expiresAt',
    'revision',
  ])
  if (config.state !== 'enabled' && config.state !== 'disabled') {
    throw ConsoleAPIError.invalidResponse()
  }
  const issuedMs = parseTimestampMs(config.issuedAt)
  const expiresMs = parseTimestampMs(config.expiresAt)
  if (issuedMs === null || expiresMs === null || expiresMs <= issuedMs) {
    throw ConsoleAPIError.invalidResponse()
  }
  return {
    state: config.state,
    revision: revision as number,
    issuedAt: config.issuedAt as string,
    expiresAt: config.expiresAt as string,
  }
}

export function parseDeviceLogStreamQueryResponse(
  value: unknown,
  expectedDeviceId: string,
): DeviceLogStreamQueryResult {
  const record = exactRecord(value, ['records', 'truncated'])
  if (!Array.isArray(record.records) || typeof record.truncated !== 'boolean') {
    throw ConsoleAPIError.invalidResponse()
  }
  return {
    records: record.records.map((item) =>
      parseDeviceLogStreamRecord(item, expectedDeviceId),
    ),
    truncated: record.truncated,
  }
}

const allowedRecordKeys = new Set([
  'deviceId',
  'occurredAt',
  'component',
  'event',
  'stage',
  'cause',
  'disposition',
])

function parseDeviceLogStreamRecord(
  value: unknown,
  expectedDeviceId: string,
): DeviceLogStreamRecord {
  const record = asRecord(value)
  for (const key of Object.keys(record)) {
    if (!allowedRecordKeys.has(key)) throw ConsoleAPIError.invalidResponse()
  }
  if (
    record.deviceId !== expectedDeviceId ||
    parseTimestampMs(record.occurredAt) === null ||
    !nonEmptyString(record.component) ||
    !nonEmptyString(record.event)
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  const stage = optionalNonEmptyString(record.stage)
  const cause = optionalNonEmptyString(record.cause)
  const disposition = optionalNonEmptyString(record.disposition)
  return {
    deviceId: record.deviceId as string,
    occurredAt: record.occurredAt as string,
    component: record.component,
    event: record.event,
    ...(stage === undefined ? {} : { stage }),
    ...(cause === undefined ? {} : { cause }),
    ...(disposition === undefined ? {} : { disposition }),
  }
}

function asRecord(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw ConsoleAPIError.invalidResponse()
  }
  return value as Record<string, unknown>
}

function exactRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  const record = asRecord(value)
  if (
    Object.keys(record).length !== keys.length ||
    keys.some((key) => !(key in record))
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return record
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0
}

function optionalNonEmptyString(value: unknown): string | undefined {
  if (value === undefined) return undefined
  if (!nonEmptyString(value)) throw ConsoleAPIError.invalidResponse()
  return value
}

function parseTimestampMs(value: unknown): number | null {
  if (typeof value !== 'string' || value.length === 0) return null
  const ms = Date.parse(value)
  return Number.isFinite(ms) ? ms : null
}
