import { ConsoleAPIError } from '../../lib/console-api-error'
import { reportUnauthenticated } from '../../lib/session-signal'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type ProviderState = 'available' | 'unavailable' | 'disabled'

export interface VulnerabilityRefresh {
  readonly provider: 'osv' | 'nvd' | 'multi'
  readonly providerState: ProviderState
  readonly inventoryAsOf: string
  readonly providerAsOf: string
  readonly completedAt: string
}

export interface VulnerabilityOverview {
  readonly refresh: VulnerabilityRefresh | null
  readonly coverage: {
    readonly seedCoverage: 'partial'
    readonly assessedInstallations: number
    readonly mappedInstallations: number
    readonly unmappedInstallations: number
    readonly caskAssessedInstallations: number
    readonly caskMappedInstallations: number
    readonly caskUnmappedInstallations: number
    readonly catalogueVersion: string
    readonly catalogueApprovedFormulae: number
    readonly cataloguePendingFormulae: number
    readonly catalogueAmbiguousFormulae: number
    readonly catalogueRejectedFormulae: number
    readonly catalogueStaleFormulae: number
  }
  readonly states: {
    readonly unmapped: number
    readonly providerUnavailable: number
    readonly zeroFindings: number
    readonly findings: number
    readonly disabled: number
  }
  readonly findings: readonly VulnerabilityFinding[]
  readonly truncated: boolean
  readonly providers: readonly AdvisoryProviderHealth[]
  readonly appAssessments?: AppAssessmentPage
}

export interface AppAssessmentPage {
  readonly items: readonly AppAssessment[]
  readonly truncated: boolean
}

export interface AppAssessment {
  readonly enrolmentId: string
  readonly identity: string
  readonly platform: 'macos' | 'ios' | 'ipados'
  readonly state:
    | 'unmapped'
    | 'zero-findings'
    | 'findings'
    | 'disabled'
    | 'provider-unavailable'
  readonly installedVersion: string | null
  readonly advisoryId: string | null
  readonly fixedVersion: string | null
  readonly severity: string | null
  readonly observedAt: string
}

export interface AdvisoryProviderHealth {
  readonly provider: 'osv' | 'nvd' | 'epss' | 'kev'
  readonly status: 'healthy' | 'failing' | 'stale' | 'disabled'
  readonly lastAttemptAt: string | null
  readonly lastSuccessAt: string | null
  readonly advisoriesSeen: number
  readonly consecutiveFailures: number
  readonly versionsWaiting: number
  readonly versionsStale: number
  readonly remedyPath: '/software/vulnerabilities'
}

export interface VulnerabilityFinding {
  readonly token: string
  readonly installedVersion: string
  readonly advisoryId: string
  readonly severity: string
  readonly fixedVersion: string | null
  readonly source: 'osv.dev' | 'nvd.nist.gov'
  readonly mappingConfidence: 'curated'
  readonly affectedInstallations: number
  readonly epssScore: number | null
  readonly epssPercentile: number | null
  readonly knownExploited: boolean | null
  readonly exploitationAsOf: string | null
}

export interface PackageFindingPage {
  readonly items: readonly PackageFinding[]
  readonly truncated: boolean
}

export interface PackageFinding {
  readonly kind: 'formula' | 'cask'
  readonly identity: string
  readonly advisoryId: string
  readonly severity: string
  readonly severityVaries: boolean
  readonly fixedVersion: string | null
  readonly source: 'osv.dev' | 'nvd.nist.gov'
  readonly mappingConfidence: 'curated'
  readonly epssScore: number | null
  readonly epssPercentile: number | null
  readonly knownExploited: boolean | null
  readonly exploitationAsOf: string | null
  readonly affectedDevices: number
  readonly acceptedDevices: number
  readonly packageAdvisories: number
  readonly packageAffectedDevices: number
  /** Some installed version of the package has no complete provider answer. */
  readonly assessmentIncomplete: boolean
}

export type FindingTransitionState = 'detected' | 'resolved'
export type FindingResolutionReason = 'uninstalled' | 'no_longer_reported'

export interface FindingTransitionPage {
  readonly items: readonly FindingTransition[]
  readonly truncated: boolean
}

export interface FindingTransition {
  readonly kind: 'formula' | 'cask'
  readonly identity: string
  readonly advisoryId: string
  readonly transition: FindingTransitionState
  readonly resolutionReason: FindingResolutionReason | null
  readonly installedVersions: readonly string[]
  readonly occurredAt: string
  readonly affectedDevices: number
}

export interface OpenFindingTrend {
  readonly items: readonly {
    readonly occurredAt: string
    readonly openFindings: number
    readonly completeness: 'complete' | 'partial' | 'missing'
  }[]
}

export interface RiskAcceptanceInput {
  readonly advisoryId: string
  readonly reason: string
  readonly expiresAt: string
  readonly packageKind?: PackageFinding['kind']
  readonly packageIdentity?: string
  readonly groupId?: string
}

export interface VulnerabilitiesApiClient {
  acceptRisk(input: RiskAcceptanceInput): Promise<void>
  overview(): Promise<VulnerabilityOverview>
  packageFindings(): Promise<PackageFindingPage>
  findingTransitions(
    state: FindingTransitionState,
    search?: string,
  ): Promise<FindingTransitionPage>
  openFindingTrend(): Promise<OpenFindingTrend>
}

export interface VulnerabilitiesApiOptions {
  readonly fetch?: typeof fetch
  readonly cookies?: () => string
  readonly onUnauthenticated?: () => void
}

export function createVulnerabilitiesApiClient(
  options: VulnerabilitiesApiOptions = {},
): VulnerabilitiesApiClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  const onUnauthenticated = options.onUnauthenticated ?? reportUnauthenticated
  async function read<T>(
    path: string,
    parse: (value: unknown) => T,
    body?: RiskAcceptanceInput,
  ): Promise<T> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) {
      onUnauthenticated()
      throw ConsoleAPIError.fromHTTPStatus(401)
    }
    let response: Response
    try {
      response = await requestFetch(path, {
        method: body === undefined ? 'GET' : 'POST',
        credentials: 'same-origin',
        redirect: 'error',
        headers:
          body === undefined
            ? { 'X-CSRF-Token': csrf }
            : { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      })
    } catch (error) {
      const failure = ConsoleAPIError.fromTransportFailure(error)
      if (failure === null) throw error
      throw failure
    }
    if (response.status !== (body === undefined ? 200 : 201)) {
      if (response.status === 401) onUnauthenticated()
      throw await ConsoleAPIError.fromHTTPResponse(response)
    }
    try {
      return parse(await response.json())
    } catch (error) {
      if (error instanceof ConsoleAPIError) throw error
      throw ConsoleAPIError.invalidResponse()
    }
  }
  return {
    async acceptRisk(input) {
      await read(
        '/api/v1/vulnerabilities/risk-acceptances',
        (value) => {
          if (!text(exact(value, ['id']).id))
            throw ConsoleAPIError.invalidResponse()
        },
        input,
      )
    },
    async overview() {
      return read('/api/v1/vulnerabilities', parseVulnerabilityOverview)
    },
    async packageFindings() {
      return read('/api/v1/vulnerabilities/packages', parsePackageFindingPage)
    },
    async findingTransitions(state, search = '') {
      const query = new URLSearchParams({ state })
      if (search.trim() !== '') query.set('q', search.trim())
      return read(
        `/api/v1/vulnerabilities/changes?${query.toString()}`,
        parseFindingTransitionPage,
      )
    },
    async openFindingTrend() {
      return read('/api/v1/vulnerabilities/trend', parseOpenFindingTrend)
    },
  }
}

export function parseOpenFindingTrend(value: unknown): OpenFindingTrend {
  const record = exact(value, ['items'])
  if (!Array.isArray(record.items)) throw ConsoleAPIError.invalidResponse()
  return {
    items: record.items.map((item) => {
      const { occurredAt, openFindings, completeness } = exact(item, [
        'occurredAt',
        'openFindings',
        'completeness',
      ])
      if (
        !timestamp(occurredAt) ||
        !count(openFindings) ||
        (completeness !== 'complete' &&
          completeness !== 'partial' &&
          completeness !== 'missing')
      )
        throw ConsoleAPIError.invalidResponse()
      return { occurredAt, openFindings, completeness }
    }),
  }
}

export function parseVulnerabilityOverview(
  value: unknown,
): VulnerabilityOverview {
  const record = exact(
    value,
    ['refresh', 'coverage', 'states', 'findings', 'truncated', 'providers'],
    ['appAssessments'],
  )
  if (
    typeof record.truncated !== 'boolean' ||
    !Array.isArray(record.findings) ||
    !Array.isArray(record.providers)
  )
    throw ConsoleAPIError.invalidResponse()
  const coverage = parseCoverage(record.coverage)
  const states = parseStates(record.states)
  if (states.unmapped !== coverage.unmappedInstallations)
    throw ConsoleAPIError.invalidResponse()
  return {
    refresh: record.refresh === null ? null : parseRefresh(record.refresh),
    coverage,
    states,
    findings: record.findings.map(parseFinding),
    truncated: record.truncated,
    providers: record.providers.map(parseProviderHealth),
    ...('appAssessments' in record
      ? { appAssessments: parseAppAssessments(record.appAssessments) }
      : {}),
  }
}

function parseAppAssessments(value: unknown): AppAssessmentPage {
  const page = exact(value, ['items', 'truncated'])
  if (!Array.isArray(page.items) || typeof page.truncated !== 'boolean')
    throw ConsoleAPIError.invalidResponse()
  const items = page.items.map((value: unknown): AppAssessment => {
    const item = exact(value, [
      'enrolmentId',
      'identity',
      'platform',
      'state',
      'installedVersion',
      'advisoryId',
      'fixedVersion',
      'severity',
      'observedAt',
    ])
    const {
      enrolmentId,
      identity,
      platform,
      state,
      installedVersion,
      advisoryId,
      fixedVersion,
      severity,
      observedAt,
    } = item
    if (
      !text(enrolmentId) ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
        enrolmentId,
      ) ||
      !text(identity) ||
      (platform !== 'macos' && platform !== 'ios' && platform !== 'ipados') ||
      (state !== 'unmapped' &&
        state !== 'zero-findings' &&
        state !== 'findings' &&
        state !== 'disabled' &&
        state !== 'provider-unavailable') ||
      (platform !== 'macos' && state !== 'unmapped') ||
      (installedVersion !== null && !text(installedVersion)) ||
      (advisoryId !== null && !text(advisoryId)) ||
      (fixedVersion !== null && !text(fixedVersion)) ||
      (severity !== null && typeof severity !== 'string') ||
      (installedVersion === null && state !== 'unmapped') ||
      (advisoryId === null) !== (severity === null) ||
      (advisoryId === null &&
        (state === 'findings' || fixedVersion !== null)) ||
      // An incomplete provider answer can still report an advisory.
      (advisoryId !== null &&
        state !== 'findings' &&
        state !== 'provider-unavailable') ||
      !timestamp(observedAt)
    )
      throw ConsoleAPIError.invalidResponse()
    return {
      enrolmentId,
      identity,
      platform,
      state,
      installedVersion,
      advisoryId,
      fixedVersion,
      severity,
      observedAt,
    }
  })
  return { items, truncated: page.truncated }
}

export function parsePackageFindingPage(value: unknown): PackageFindingPage {
  const record = exact(value, ['items', 'truncated'])
  if (!Array.isArray(record.items) || typeof record.truncated !== 'boolean')
    throw ConsoleAPIError.invalidResponse()
  const items = record.items.map(parsePackageFinding)
  const totals = new Map<string, readonly [number, number]>()
  for (const item of items) {
    const key = `${item.kind}\u0000${item.identity}`
    const previous = totals.get(key)
    if (
      previous !== undefined &&
      (previous[0] !== item.packageAdvisories ||
        previous[1] !== item.packageAffectedDevices)
    )
      throw ConsoleAPIError.invalidResponse()
    totals.set(key, [item.packageAdvisories, item.packageAffectedDevices])
  }
  return { items, truncated: record.truncated }
}

export function parseFindingTransitionPage(
  value: unknown,
): FindingTransitionPage {
  const record = exact(value, ['items', 'truncated'])
  if (!Array.isArray(record.items) || typeof record.truncated !== 'boolean')
    throw ConsoleAPIError.invalidResponse()
  return {
    items: record.items.map(parseFindingTransition),
    truncated: record.truncated,
  }
}

function parseRefresh(value: unknown): VulnerabilityRefresh {
  const record = exact(value, [
    'provider',
    'providerState',
    'inventoryAsOf',
    'providerAsOf',
    'completedAt',
  ])
  if (
    (record.provider !== 'osv' &&
      record.provider !== 'nvd' &&
      record.provider !== 'multi') ||
    !providerState(record.providerState) ||
    !timestamp(record.inventoryAsOf) ||
    !timestamp(record.providerAsOf) ||
    !timestamp(record.completedAt)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    provider: record.provider,
    providerState: record.providerState,
    inventoryAsOf: record.inventoryAsOf,
    providerAsOf: record.providerAsOf,
    completedAt: record.completedAt,
  }
}
function parseCoverage(value: unknown): VulnerabilityOverview['coverage'] {
  const record = exact(value, [
    'seedCoverage',
    'assessedInstallations',
    'mappedInstallations',
    'unmappedInstallations',
    'caskAssessedInstallations',
    'caskMappedInstallations',
    'caskUnmappedInstallations',
    'catalogueVersion',
    'catalogueApprovedFormulae',
    'cataloguePendingFormulae',
    'catalogueAmbiguousFormulae',
    'catalogueRejectedFormulae',
    'catalogueStaleFormulae',
  ])
  if (
    record.seedCoverage !== 'partial' ||
    !count(record.assessedInstallations) ||
    !count(record.mappedInstallations) ||
    !count(record.unmappedInstallations) ||
    !count(record.caskAssessedInstallations) ||
    !count(record.caskMappedInstallations) ||
    !count(record.caskUnmappedInstallations) ||
    !text(record.catalogueVersion) ||
    !count(record.catalogueApprovedFormulae) ||
    !count(record.cataloguePendingFormulae) ||
    !count(record.catalogueAmbiguousFormulae) ||
    !count(record.catalogueRejectedFormulae) ||
    !count(record.catalogueStaleFormulae) ||
    record.mappedInstallations + record.unmappedInstallations !==
      record.assessedInstallations ||
    record.caskMappedInstallations + record.caskUnmappedInstallations !==
      record.caskAssessedInstallations ||
    record.caskAssessedInstallations > record.assessedInstallations
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    seedCoverage: record.seedCoverage,
    assessedInstallations: record.assessedInstallations,
    mappedInstallations: record.mappedInstallations,
    unmappedInstallations: record.unmappedInstallations,
    caskAssessedInstallations: record.caskAssessedInstallations,
    caskMappedInstallations: record.caskMappedInstallations,
    caskUnmappedInstallations: record.caskUnmappedInstallations,
    catalogueVersion: record.catalogueVersion,
    catalogueApprovedFormulae: record.catalogueApprovedFormulae,
    cataloguePendingFormulae: record.cataloguePendingFormulae,
    catalogueAmbiguousFormulae: record.catalogueAmbiguousFormulae,
    catalogueRejectedFormulae: record.catalogueRejectedFormulae,
    catalogueStaleFormulae: record.catalogueStaleFormulae,
  }
}
function parseStates(value: unknown): VulnerabilityOverview['states'] {
  const record = exact(value, [
    'unmapped',
    'providerUnavailable',
    'zeroFindings',
    'findings',
    'disabled',
  ])
  if (
    !count(record.unmapped) ||
    !count(record.providerUnavailable) ||
    !count(record.zeroFindings) ||
    !count(record.findings) ||
    !count(record.disabled)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    unmapped: record.unmapped,
    providerUnavailable: record.providerUnavailable,
    zeroFindings: record.zeroFindings,
    findings: record.findings,
    disabled: record.disabled,
  }
}
function parseFinding(value: unknown): VulnerabilityFinding {
  const record = exact(value, [
    'token',
    'installedVersion',
    'advisoryId',
    'severity',
    'fixedVersion',
    'source',
    'mappingConfidence',
    'affectedInstallations',
    'epssScore',
    'epssPercentile',
    'knownExploited',
    'exploitationAsOf',
  ])
  if (
    !text(record.token) ||
    !text(record.installedVersion) ||
    !text(record.advisoryId) ||
    typeof record.severity !== 'string' ||
    !(record.fixedVersion === null || text(record.fixedVersion)) ||
    (record.source !== 'osv.dev' && record.source !== 'nvd.nist.gov') ||
    record.mappingConfidence !== 'curated' ||
    !count(record.affectedInstallations) ||
    record.affectedInstallations === 0 ||
    !optionalProbability(record.epssScore) ||
    !optionalProbability(record.epssPercentile) ||
    !(
      record.knownExploited === null ||
      typeof record.knownExploited === 'boolean'
    ) ||
    !(record.exploitationAsOf === null || timestamp(record.exploitationAsOf))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    token: record.token,
    installedVersion: record.installedVersion,
    advisoryId: record.advisoryId,
    severity: record.severity,
    fixedVersion: record.fixedVersion,
    source: record.source,
    mappingConfidence: record.mappingConfidence,
    affectedInstallations: record.affectedInstallations,
    epssScore: record.epssScore,
    epssPercentile: record.epssPercentile,
    knownExploited: record.knownExploited,
    exploitationAsOf: record.exploitationAsOf,
  }
}
function parsePackageFinding(value: unknown): PackageFinding {
  const record = exact(value, [
    'kind',
    'identity',
    'advisoryId',
    'severity',
    'severityVaries',
    'fixedVersion',
    'source',
    'mappingConfidence',
    'epssScore',
    'epssPercentile',
    'knownExploited',
    'exploitationAsOf',
    'affectedDevices',
    'acceptedDevices',
    'packageAdvisories',
    'packageAffectedDevices',
    'assessmentIncomplete',
  ])
  if (
    (record.kind !== 'formula' && record.kind !== 'cask') ||
    !text(record.identity) ||
    !text(record.advisoryId) ||
    typeof record.severity !== 'string' ||
    typeof record.severityVaries !== 'boolean' ||
    !(record.fixedVersion === null || text(record.fixedVersion)) ||
    (record.source !== 'osv.dev' && record.source !== 'nvd.nist.gov') ||
    record.mappingConfidence !== 'curated' ||
    !optionalProbability(record.epssScore) ||
    !optionalProbability(record.epssPercentile) ||
    !(
      record.knownExploited === null ||
      typeof record.knownExploited === 'boolean'
    ) ||
    !(record.exploitationAsOf === null || timestamp(record.exploitationAsOf)) ||
    !positiveCount(record.affectedDevices) ||
    !positiveCount(record.packageAdvisories) ||
    !positiveCount(record.packageAffectedDevices) ||
    typeof record.assessmentIncomplete !== 'boolean' ||
    !count(record.acceptedDevices) ||
    record.acceptedDevices > record.affectedDevices ||
    record.affectedDevices > record.packageAffectedDevices
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    kind: record.kind,
    identity: record.identity,
    advisoryId: record.advisoryId,
    severity: record.severity,
    severityVaries: record.severityVaries,
    fixedVersion: record.fixedVersion,
    source: record.source,
    mappingConfidence: record.mappingConfidence,
    epssScore: record.epssScore,
    epssPercentile: record.epssPercentile,
    knownExploited: record.knownExploited,
    exploitationAsOf: record.exploitationAsOf,
    affectedDevices: record.affectedDevices,
    acceptedDevices: record.acceptedDevices,
    packageAdvisories: record.packageAdvisories,
    packageAffectedDevices: record.packageAffectedDevices,
    assessmentIncomplete: record.assessmentIncomplete,
  }
}
function parseFindingTransition(value: unknown): FindingTransition {
  const record = exact(value, [
    'kind',
    'identity',
    'advisoryId',
    'transition',
    'resolutionReason',
    'installedVersions',
    'occurredAt',
    'affectedDevices',
  ])
  if (
    (record.kind !== 'formula' && record.kind !== 'cask') ||
    !text(record.identity) ||
    !text(record.advisoryId) ||
    (record.transition !== 'detected' && record.transition !== 'resolved') ||
    !(
      record.resolutionReason === null ||
      record.resolutionReason === 'uninstalled' ||
      record.resolutionReason === 'no_longer_reported'
    ) ||
    !Array.isArray(record.installedVersions) ||
    record.installedVersions.length === 0 ||
    !record.installedVersions.every(text) ||
    !timestamp(record.occurredAt) ||
    !positiveCount(record.affectedDevices) ||
    (record.transition === 'detected') !== (record.resolutionReason === null)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    kind: record.kind,
    identity: record.identity,
    advisoryId: record.advisoryId,
    transition: record.transition,
    resolutionReason: record.resolutionReason,
    installedVersions: record.installedVersions,
    occurredAt: record.occurredAt,
    affectedDevices: record.affectedDevices,
  }
}
function providerState(value: unknown): value is ProviderState {
  return (
    value === 'available' || value === 'unavailable' || value === 'disabled'
  )
}
function timestamp(value: unknown): value is string {
  return text(value) && !Number.isNaN(Date.parse(value))
}
function text(value: unknown): value is string {
  return typeof value === 'string' && value !== ''
}
function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}
function positiveCount(value: unknown): value is number {
  return count(value) && value > 0
}
function optionalProbability(value: unknown): value is number | null {
  return (
    value === null ||
    (typeof value === 'number' &&
      Number.isFinite(value) &&
      value >= 0 &&
      value <= 1)
  )
}
function parseProviderHealth(value: unknown): AdvisoryProviderHealth {
  const record = exact(value, [
    'provider',
    'status',
    'lastAttemptAt',
    'lastSuccessAt',
    'advisoriesSeen',
    'consecutiveFailures',
    'versionsWaiting',
    'versionsStale',
    'remedyPath',
  ])
  if (
    (record.provider !== 'osv' &&
      record.provider !== 'nvd' &&
      record.provider !== 'epss' &&
      record.provider !== 'kev') ||
    (record.status !== 'healthy' &&
      record.status !== 'failing' &&
      record.status !== 'stale' &&
      record.status !== 'disabled') ||
    !(record.lastAttemptAt === null || timestamp(record.lastAttemptAt)) ||
    !(record.lastSuccessAt === null || timestamp(record.lastSuccessAt)) ||
    !count(record.advisoriesSeen) ||
    !count(record.consecutiveFailures) ||
    !count(record.versionsWaiting) ||
    !count(record.versionsStale) ||
    record.remedyPath !== '/software/vulnerabilities'
  )
    throw ConsoleAPIError.invalidResponse()
  return record as unknown as AdvisoryProviderHealth
}
function exact(
  value: unknown,
  keys: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).some(
      (key) => !keys.includes(key) && !optional.includes(key),
    ) ||
    keys.some((key) => !Object.hasOwn(record, key))
  )
    throw ConsoleAPIError.invalidResponse()
  return record
}
