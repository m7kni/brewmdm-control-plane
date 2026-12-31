import ubuntuLimits from '../../../../api/device-facts-v5-limits.v1.json' with { type: 'json' }
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  toConsoleAPIError,
  type ConsoleOperation,
} from '../../lib/console-api-error'
import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { reportUnauthenticated } from '../../lib/session-signal'
import type { TimestampValue } from '../../components'

export type UbuntuSwitchState =
  'enabled' | 'disabled-not-granted' | 'disabled-stop-file'

export type UbuntuTrustState =
  | 'ready'
  | 'key-missing'
  | 'key-invalid'
  | 'identity-unavailable'
  | 'unsupported-host'
  | 'state-damaged'

export type UbuntuAssessmentState = 'complete' | 'stale' | 'unavailable'

export type UbuntuPlanStatus =
  'ready' | 'requires-additional-changes' | 'held' | 'blocked'

export type UbuntuRequestState =
  | 'waiting-for-host'
  | 'delivered'
  | 'succeeded'
  | 'already-installed'
  | 'refused'
  | 'unavailable'
  | 'failed'
  | 'outcome-unknown'
  | 'expired'
  | 'closed'
  | 'cancelled'

export interface UbuntuPackageRef {
  readonly name: string
  readonly architecture: string
}

export interface UbuntuPlanPackage {
  readonly name: string
  readonly architecture: string
  readonly installed: string
  readonly candidate: string
  readonly component: string
  readonly sha256: string
  readonly selection: 'requested' | 'linked'
}

export interface UbuntuUpdateCandidate {
  readonly name: string
  readonly architecture: string
  readonly installed: string
  readonly candidate: string
  readonly component: string
  readonly sha256: string
  readonly eligibility: 'eligible' | 'held' | 'blocked'
  readonly planStatus: UbuntuPlanStatus
  readonly requiredUpgrades: readonly UbuntuPackageRef[]
  readonly blockReason?: string | null
}

export interface UbuntuAssessmentView {
  readonly state: UbuntuAssessmentState
  readonly observationId: string | null
  readonly observedAt: string | null
  readonly indexDate: string | null
  readonly indexExpiresAt: string | null
  readonly expired: boolean
  readonly updates: readonly UbuntuUpdateCandidate[]
}

export interface UbuntuRequestSummary {
  readonly runId: string
  readonly deviceId: string
  readonly deviceName: string
  readonly observationId: string
  readonly state: string
  readonly closedReason: string | null
  readonly refusalReason: string | null
  readonly requestedCount: number
  readonly linkedCount: number
  readonly packageCount: number
  readonly requestedByUserId: string
  readonly requestedByDisplayName: string | null
  readonly viaAgentCredential: boolean
  readonly createdAt: string
  readonly expiresAt: string
  readonly deliveredAt: string | null
  readonly finishedAt: string | null
  readonly rebootRequiredBefore: boolean | null
  readonly rebootRequiredAfter: boolean | null
  readonly dpkgExitCode: number | null
  readonly canCancel: boolean
}

export interface UbuntuDeviceOverview {
  readonly deviceId: string
  readonly deviceName: string
  readonly platform: string
  readonly reported: boolean
  readonly runnerVersion: string | null
  readonly switchState: UbuntuSwitchState | null
  readonly trustState: UbuntuTrustState | null
  readonly keyEpoch: number | null
  readonly keyFingerprint: string | null
  readonly keyEligible: boolean
  readonly keyHoldReason: string | null
  readonly lastRefusal: string | null
  readonly rebootRequired: boolean | null
  readonly statusAt: string | null
  readonly lastPolledAt: string | null
  readonly assessment: UbuntuAssessmentView | null
  readonly activeRequest: UbuntuRequestSummary | null
  readonly recentRequests: readonly UbuntuRequestSummary[]
}

export interface UbuntuPlanPreview {
  readonly deviceId: string
  readonly observationId: string
  readonly observedAt: string
  readonly indexDate: string
  readonly indexExpiresAt: string
  readonly expiresAt: string
  readonly rebootRequired: boolean | null
  readonly requested: readonly UbuntuPlanPackage[]
  readonly linked: readonly UbuntuPlanPackage[]
  readonly packages: readonly UbuntuPlanPackage[]
}

export interface UbuntuPackageOutcome {
  readonly name: string
  readonly architecture: string
  readonly expectedInstalled: string
  readonly expectedCandidate: string
  readonly observedBefore: string | null
  readonly observedAfter: string | null
  readonly status: string
}

export interface UbuntuTransactionResult {
  readonly outcome: string
  readonly refusalReason: string | null
  readonly startedAt: string | null
  readonly finishedAt: string
  readonly rebootRequiredBefore: boolean | null
  readonly rebootRequiredAfter: boolean | null
  readonly dpkgExitCode: number | null
  readonly packages: readonly UbuntuPackageOutcome[]
  readonly receivedAt: string
}

export interface UbuntuInventoryPackageUpdate {
  readonly name: string
  readonly architecture: string
  readonly installed: string
  readonly candidate: string
  readonly eligibility: string
}

export interface UbuntuLatestInventorySnapshot {
  readonly collectedAt: string | null
  readonly assessmentState: string | null
  readonly observationId: string | null
  readonly observedAt: string | null
  readonly indexExpiresAt: string | null
  readonly rebootRequired: boolean | null
  readonly statusAt: string | null
  readonly pendingPlannedPackages: readonly UbuntuInventoryPackageUpdate[]
}

export interface UbuntuRequestDetail extends UbuntuRequestSummary {
  readonly indexExpiresAt: string
  readonly signingKeyEpoch: number | null
  readonly issuedAt: string | null
  readonly packages: readonly UbuntuPlanPackage[]
  readonly transactionResult: UbuntuTransactionResult | null
  readonly latestInventory: UbuntuLatestInventorySnapshot | null
}

export interface UbuntuCreateRequestResult {
  readonly request: UbuntuRequestDetail
  readonly replayed: boolean
}

export interface UbuntuListCursor {
  readonly before: string
  readonly beforeRunId: string
}

export interface UbuntuRequestList {
  readonly items: readonly UbuntuRequestSummary[]
  readonly nextCursor: UbuntuListCursor | null
}

export interface UbuntuListFilters {
  readonly deviceId?: string
  readonly state?: string
  readonly limit?: number
  readonly before?: string
  readonly beforeRunId?: string
}

export interface UbuntuUpdatesApiClient {
  getDeviceOverview(
    deviceId: string,
    options?: ConsoleReadOptions,
  ): Promise<UbuntuDeviceOverview>
  previewPlan(
    deviceId: string,
    input: {
      readonly observationId: string
      readonly requestedPackages: readonly UbuntuPackageRef[]
    },
  ): Promise<UbuntuPlanPreview>
  createRequest(
    deviceId: string,
    idempotencyKey: string,
    input: {
      readonly observationId: string
      readonly requestedPackages: readonly UbuntuPackageRef[]
      readonly reviewedPackages: readonly UbuntuPlanPackage[]
    },
  ): Promise<UbuntuCreateRequestResult>
  listRequests(
    filters?: UbuntuListFilters,
    options?: ConsoleReadOptions,
  ): Promise<UbuntuRequestList>
  getRequest(
    runId: string,
    options?: ConsoleReadOptions,
  ): Promise<UbuntuRequestDetail>
  cancelRequest(runId: string): Promise<UbuntuRequestDetail>
}

export function createUbuntuUpdatesApiClient(
  fetchImpl: typeof fetch = fetch,
): UbuntuUpdatesApiClient {
  async function request<T>(
    path: string,
    options: {
      readonly method?: 'GET' | 'POST'
      readonly body?: unknown
      readonly idempotencyKey?: string
      readonly read?: ConsoleReadOptions
    } = {},
  ): Promise<T> {
    const method = options.method ?? 'GET'
    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...(method === 'GET' ? consolePollHeaders(options.read?.background) : {}),
    }
    // The browser request contract applies to list, detail and device reads too.
    const csrf =
      typeof document !== 'undefined' ? readCSRFCookie(document.cookie) : null
    if (csrf !== null) headers['X-CSRF-Token'] = csrf
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json'
      if (options.idempotencyKey !== undefined) {
        headers['Idempotency-Key'] = options.idempotencyKey
      }
    }
    let response: Response
    try {
      response = await fetchImpl(path, {
        method,
        credentials: 'same-origin',
        headers,
        body:
          options.body === undefined ? undefined : JSON.stringify(options.body),
      })
    } catch (error) {
      throw (
        ConsoleAPIError.fromTransportFailure(error) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (!response.ok) {
      if (response.status === 401) reportUnauthenticated()
      throw await ConsoleAPIError.fromHTTPResponse(response)
    }
    let parsed: unknown = null
    try {
      parsed = await response.json()
    } catch {
      parsed = null
    }
    if (parsed === null || typeof parsed !== 'object') {
      throw ConsoleAPIError.invalidResponse()
    }
    return parsed as T
  }

  return {
    getDeviceOverview(deviceId, options) {
      return request<UbuntuDeviceOverview>(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/ubuntu-security-updates`,
        { read: options },
      )
    },
    previewPlan(deviceId, input) {
      return request<UbuntuPlanPreview>(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/ubuntu-security-updates/plan`,
        { method: 'POST', body: input },
      )
    },
    createRequest(deviceId, idempotencyKey, input) {
      return request<UbuntuCreateRequestResult>(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/ubuntu-security-updates`,
        { method: 'POST', body: input, idempotencyKey },
      )
    },
    listRequests(filters = {}, options) {
      const params = new URLSearchParams()
      if (filters.deviceId) params.set('deviceId', filters.deviceId)
      if (filters.state) params.set('state', filters.state)
      if (filters.limit !== undefined)
        params.set('limit', String(filters.limit))
      if (filters.before && filters.beforeRunId) {
        params.set('before', filters.before)
        params.set('beforeRunId', filters.beforeRunId)
      }
      const query = params.toString()
      return request<UbuntuRequestList>(
        `/api/v1/ubuntu-security-updates${query === '' ? '' : `?${query}`}`,
        { read: options },
      )
    },
    getRequest(runId, options) {
      return request<UbuntuRequestDetail>(
        `/api/v1/ubuntu-security-updates/${encodeURIComponent(runId)}`,
        { read: options },
      )
    },
    cancelRequest(runId) {
      return request<UbuntuRequestDetail>(
        `/api/v1/ubuntu-security-updates/${encodeURIComponent(runId)}/cancel`,
        { method: 'POST', body: {} },
      )
    },
  }
}

export const ubuntuRequestStateOptions: readonly {
  readonly value: UbuntuRequestState
  readonly label: string
}[] = [
  { value: 'waiting-for-host', label: 'Waiting for host' },
  { value: 'delivered', label: 'Delivered' },
  { value: 'succeeded', label: 'Succeeded' },
  { value: 'already-installed', label: 'Already installed' },
  { value: 'refused', label: 'Refused' },
  { value: 'unavailable', label: 'Unavailable' },
  { value: 'failed', label: 'Failed' },
  { value: 'outcome-unknown', label: 'Outcome unknown' },
  { value: 'expired', label: 'Expired' },
  { value: 'closed', label: 'Closed' },
  { value: 'cancelled', label: 'Cancelled' },
]

export function ubuntuStatePresentation(state: string): {
  readonly label: string
  readonly tone: 'neutral' | 'info' | 'success' | 'warn' | 'danger'
} {
  switch (state) {
    case 'waiting-for-host':
      return { label: 'Waiting for host', tone: 'info' }
    case 'delivered':
      return { label: 'Delivered', tone: 'info' }
    case 'succeeded':
      return { label: 'Succeeded', tone: 'success' }
    case 'already-installed':
      return { label: 'Already installed', tone: 'success' }
    case 'refused':
      return { label: 'Refused', tone: 'warn' }
    case 'unavailable':
      return { label: 'Unavailable', tone: 'warn' }
    case 'failed':
      return { label: 'Failed', tone: 'danger' }
    case 'outcome-unknown':
      return { label: 'Outcome unknown', tone: 'danger' }
    case 'expired':
      return { label: 'Expired', tone: 'neutral' }
    case 'closed':
      return { label: 'Closed', tone: 'neutral' }
    case 'cancelled':
      return { label: 'Cancelled', tone: 'neutral' }
    default:
      return { label: state, tone: 'neutral' }
  }
}

export function ubuntuSwitchLabel(state: string | null): string {
  switch (state) {
    case 'enabled':
      return 'Enabled on host'
    case 'disabled-not-granted':
      return 'Disabled (not enabled on host)'
    case 'disabled-stop-file':
      return 'Stopped on host (stop file present)'
    case null:
      return 'Not reported'
    default:
      return state
  }
}

export function ubuntuTrustLabel(state: string | null): string {
  switch (state) {
    case 'ready':
      return 'Ready'
    case 'key-missing':
      return 'Signing key not pinned on host'
    case 'key-invalid':
      return 'Pinned signing key invalid'
    case 'identity-unavailable':
      return 'Host identity unavailable'
    case 'unsupported-host':
      return 'Unsupported host'
    case 'state-damaged':
      return 'Host updater state damaged'
    case null:
      return 'Not reported'
    default:
      return state
  }
}

export function ubuntuRebootLabel(value: boolean | null | undefined): string {
  if (value === true) return 'Reboot required'
  if (value === false) return 'No reboot required'
  return 'Unknown'
}

export function ubuntuPlanStatusLabel(status: string): string {
  switch (status) {
    case 'ready':
      return 'Ready'
    case 'requires-additional-changes':
      return 'Requires additional changes'
    case 'held':
      return 'Held'
    case 'blocked':
      return 'Blocked'
    default:
      return status
  }
}

export function ubuntuReasonLabel(
  reason: string | null | undefined,
): string | null {
  if (!reason) return null
  switch (reason) {
    case 'requester-ended':
      return 'Requester permission ended before delivery'
    case 'host-not-enabled':
      return 'Host local switch is not enabled'
    case 'host-stopped':
      return 'Host stop file is present'
    case 'trust-unavailable':
      return 'Host signing trust is unavailable'
    case 'signature-invalid':
      return 'Signature verification failed'
    case 'wrong-server':
      return 'Server identity or key epoch mismatch'
    case 'wrong-host':
      return 'Host identity mismatch'
    case 'issued-in-future':
      return 'Request issued in the future'
    case 'expired':
      return 'Request expired before execution'
    case 'unsupported-host':
      return 'Unsupported host release'
    case 'stale-index':
      return 'Package index is stale'
    case 'index-untrusted':
      return 'Package index signature verification failed'
    case 'package-lock-busy':
      return 'Another package manager holds the APT or dpkg lock'
    case 'package-held':
      return 'A planned package is held by dpkg'
    case 'package-phased-or-pinned':
      return 'A planned package is deferred by phasing or APT pinning'
    case 'installed-version-changed':
      return 'Installed version changed since review'
    case 'candidate-changed':
      return 'Candidate version or hash changed since review'
    case 'plan-changed':
      return 'APT solver plan changed since review'
    case 'removal-in-plan':
      return 'APT plan required package removal'
    case 'downgrade-in-plan':
      return 'APT plan required package downgrade'
    case 'download-failed':
      return 'Archive download failed'
    case 'archive-hash-mismatch':
      return 'Downloaded archive SHA-256 did not match signed plan'
    case 'state-damaged':
      return 'Host updater state is damaged'
    case 'dpkg-hold':
      return 'Held by dpkg'
    case 'incomplete-install':
      return 'Incomplete dpkg state'
    case 'architecture-change':
      return 'Requires architecture change'
    case 'requires-new-package':
      return 'Requires installing a new package'
    case 'requires-removal':
      return 'Requires removing an installed package'
    case 'requires-downgrade':
      return 'Requires downgrading a package'
    case 'requires-non-security-package':
      return 'Requires a non-security package'
    case 'requires-held-package':
      return 'Requires upgrading a held package'
    case 'phased-deferred':
      return 'Deferred by Ubuntu phased updates'
    case 'solver-failed':
      return 'Dependency resolution failed'
    case 'plan-too-large':
      return 'Linked upgrade set exceeds plan limit'
    default:
      return reason
  }
}

export function ubuntuPackageOutcomeLabel(status: string): string {
  switch (status) {
    case 'upgraded':
      return 'Upgraded'
    case 'already-installed':
      return 'Already installed'
    case 'unchanged':
      return 'Unchanged'
    case 'failed':
      return 'Failed'
    case 'unknown':
      return 'Unknown'
    default:
      return status
  }
}

export function ubuntuAssessmentStaleAt(
  assessment:
    | Pick<UbuntuAssessmentView, 'observedAt' | 'indexExpiresAt'>
    | null
    | undefined,
): number | null {
  if (!assessment?.observedAt || !assessment.indexExpiresAt) return null
  const observedMs = Date.parse(assessment.observedAt)
  const indexExpiresMs = Date.parse(assessment.indexExpiresAt)
  if (!Number.isFinite(observedMs) || !Number.isFinite(indexExpiresMs)) {
    return null
  }
  // Index expiry is exclusive. The observation is still valid at the age limit.
  return Math.min(
    indexExpiresMs,
    observedMs + ubuntuLimits.maximumAssessmentAgeSeconds * 1000 + 1,
  )
}

export function isUbuntuAssessmentStale(
  assessment:
    | Pick<
        UbuntuAssessmentView,
        'state' | 'expired' | 'observedAt' | 'indexExpiresAt'
      >
    | null
    | undefined,
  nowMs: number = Date.now(),
): boolean {
  if (!assessment) return false
  if (assessment.state === 'stale') return true
  if (assessment.state !== 'complete') return false
  if (assessment.expired) return true
  const staleAt = ubuntuAssessmentStaleAt(assessment)
  return staleAt === null || nowMs >= staleAt
}

export function isUbuntuRequestOpen(state: string): boolean {
  return state === 'waiting-for-host' || state === 'delivered'
}

export function rfc3339Timestamp(value: string): TimestampValue {
  return { kind: 'rfc3339', value }
}

export function ubuntuErrorMessage(
  error: unknown,
  operation?: ConsoleOperation,
): string {
  const apiError = toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse()
  return consoleAPIErrorMessage(apiError, operation)
}
