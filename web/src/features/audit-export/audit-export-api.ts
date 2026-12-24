import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type AuditExportFormat = 'json' | 'csv'
export type AuditExportRangePreset = '24h' | '7d' | '30d' | 'custom'

const categoryNames: Record<string, string> = {
  mdm: 'MDM',
  api: 'API',
  scim: 'SCIM',
  homebrew: 'Homebrew',
}

// UK spelling, product names and acronyms in the admitted audit catalogue; wire
// IDs stay intact. Product names change case only, so that a label can still be
// typed into the event search.
const auditLabelWords = new Map<string, string>([
  ['acme', 'ACME'],
  ['ade', 'ADE'],
  ['apple', 'Apple'],
  ['apps', 'Apps'],
  ['books', 'Books'],
  ['business', 'Business'],
  ['ca', 'CA'],
  ['filevault', 'FileVault'],
  ['ios', 'iOS'],
  ['macos', 'macOS'],
  ['oidc', 'OIDC'],
  ['pppc', 'PPPC'],
  ['prk', 'PRK'],
  ['enrollment', 'enrolment'],
  ['preauthorization', 'preauthorisation'],
  ['materialized', 'materialised'],
])

export function auditEventLabel(eventType: string): string {
  const words = eventType
    .split(/[.\-_]+/u)
    .filter(Boolean)
    .map((word) => auditLabelWords.get(word) ?? word)
  return words
    .map((word, index) => {
      if (index === 0 && categoryNames[word]) return categoryNames[word]
      return index === 0 ? word.charAt(0).toUpperCase() + word.slice(1) : word
    })
    .join(' ')
}

// Mirror the stored Sensitive access category in auditexport.eventInCategory.
// The catalogue still supplies the names; this only filters picker choices.
const storedSensitiveAuditNames = new Set([
  'export.downloaded',
  'mdm.activation-lock.bypass-code-revealed',
  'mdm.declaration.revision-values-read',
  'mdm.filevault.prk-revealed',
  'mdm.filevault.reveal-burst',
  'mdm.local-admin.password-revealed',
  'mdm.location.read',
  'mdm.profile.downloaded',
  'mdm.recovery-lock.password-revealed',
  'sensitive.reveal.burst',
  'sensitive.value.read',
])

export function auditNamesForCategory(
  names: readonly string[],
  category: string,
): readonly string[] {
  if (category === '') return names
  if (category === 'sensitive')
    return names.filter((name) => storedSensitiveAuditNames.has(name))
  return names.filter((name) => name.split('.')[0] === category)
}

const categoryLabels: Record<string, string> = {
  ...categoryNames,
  sensitive: 'Sensitive access',
}

export function groupAuditEventTypes(types: readonly string[]) {
  const groups = new Map<string, string[]>()
  for (const type of types) {
    const category = type.split('.')[0] ?? type
    groups.set(category, [...(groups.get(category) ?? []), type])
  }
  return [...groups]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([category, items]) => ({
      category,
      label: categoryLabels[category] ?? auditEventLabel(category),
      types: items.sort(),
    }))
}

const auditSubjectKinds = [
  'person',
  'device',
  'enrolment',
  'group',
  'operation',
  'signed-package',
  'brewfile',
] as const

const localCommandEventType = 'package.local-command.outcome'

export const localCommandLabels = {
  update: 'Update',
  'upgrade-all': 'Upgrade all',
  upgrade: 'Upgrade',
  install: 'Install',
  uninstall: 'Uninstall',
} as const

export const localCommandDispositionLabels = {
  completed: 'No packages to upgrade',
  denied: 'Denied',
  'report-pending': 'Report pending',
  'policy-unavailable-or-corrupt': 'Policy unavailable or corrupt',
  'target-denied': 'Package denied',
  'prediction-unavailable-or-ambiguous':
    'Package changes could not be predicted',
  'predicted-member-denied': 'Predicted dependency denied',
  'pre-state-changed': 'Package state changed before execution',
  'executed-contained': 'Executed and contained',
  'executed-with-admitted-divergence': 'Executed with an allowed difference',
  'execution-failed-contained': 'Execution failed and was contained',
  'containment-breach': 'Containment breach',
  'containment-unknown': 'Containment unknown',
} as const

interface LocalCommandOutcome {
  readonly commandKind: keyof typeof localCommandLabels
  readonly disposition: keyof typeof localCommandDispositionLabels
}

function validLocalCommandOutcome(
  value: unknown,
): value is LocalCommandOutcome {
  return (
    closedRecord(value, ['commandKind', 'disposition']) &&
    typeof value.commandKind === 'string' &&
    Object.hasOwn(localCommandLabels, value.commandKind) &&
    typeof value.disposition === 'string' &&
    Object.hasOwn(localCommandDispositionLabels, value.disposition) &&
    (value.disposition !== 'completed' || value.commandKind === 'upgrade-all')
  )
}

export interface AuditTimelineEvent {
  readonly id: string
  readonly eventType: string
  readonly actorUserId: string | null
  readonly actorDeviceId: string | null
  readonly subjectId: string | null
  readonly occurredAt: string
  readonly actorUserName?: string
  readonly actorDeviceName?: string
  readonly actorTokenId?: string
  readonly actorTokenName?: string
  readonly subjectName?: string
  readonly subjectKind?: (typeof auditSubjectKinds)[number]
  readonly changes?: {
    readonly field?: string
    readonly before: unknown
    readonly after: unknown
  }
  readonly exportSummary?: {
    readonly kind: 'compliance-posture-devices'
    readonly scope: 'devices'
    readonly rowCount: number
  }
  readonly localCommandOutcome?: LocalCommandOutcome
}

export interface AuditTimelinePage {
  readonly items: readonly AuditTimelineEvent[]
  readonly hasMore: boolean
  readonly windowTruncated: boolean
  readonly windowToken: string
  readonly nextCursor: string
}

export function auditExportScope({
  eventTypes,
  preset,
  customFrom,
  customUntil,
  now = new Date(),
}: {
  readonly eventTypes: readonly string[]
  readonly preset: AuditExportRangePreset
  readonly customFrom: string
  readonly customUntil: string
  readonly now?: Date
}): AuditExportRequest['scope'] {
  if (preset === 'custom')
    return {
      eventTypes,
      ...(customFrom === ''
        ? {}
        : { from: new Date(customFrom).toISOString() }),
      ...(customUntil === ''
        ? {}
        : { until: new Date(customUntil).toISOString() }),
    }

  const seconds =
    preset === '24h'
      ? 24 * 60 * 60
      : preset === '7d'
        ? 7 * 24 * 60 * 60
        : 30 * 24 * 60 * 60
  return {
    eventTypes,
    from: new Date(now.getTime() - seconds * 1000).toISOString(),
    until: now.toISOString(),
  }
}

export interface AuditExportRequest {
  readonly format: AuditExportFormat
  readonly scope: {
    readonly eventTypes: readonly string[]
    readonly from?: string
    readonly until?: string
    readonly category?: string
    readonly actorId?: string
    readonly deviceId?: string
    readonly search?: string
    readonly windowToken?: string
    readonly windowUpper?: { readonly at: string; readonly id: string }
    readonly windowLower?: { readonly at: string; readonly id: string }
    readonly windowTruncated?: boolean
  }
}

export interface AuditExportDownload {
  readonly blob: Blob
  readonly filename: string
  readonly digest: string
  readonly rowCount: number
  readonly maximumRows: number
  readonly truncated: boolean
  readonly expiresAt: string
}

export interface AuditExportHistoryItem {
  readonly id: string
  readonly requestedByUserId: string
  readonly format: AuditExportFormat
  readonly scope: AuditExportRequest['scope']
  readonly rowCount: number
  readonly maximumRows: number
  readonly truncated: boolean
  readonly state: 'available' | 'expired'
  readonly createdAt: string
  readonly expiresAt: string
}

export interface AuditPersonOption {
  readonly id: string
  readonly name: string
}

export interface AuditExportApiClient {
  exportArtifact(request: AuditExportRequest): Promise<AuditExportDownload>
  list(): Promise<readonly AuditExportHistoryItem[]>
  eventTypes(): Promise<readonly string[]>
  people(
    search: string,
    signal?: AbortSignal,
  ): Promise<readonly AuditPersonOption[]>
  downloadArtifact(id: string): Promise<AuditExportDownload>
  timeline(
    query: {
      category: string
      actor: string
      search: string
      eventNames: readonly string[]
      from?: string
      until?: string
      device?: string
      cursor?: string
      eventId?: string
    },
    signal?: AbortSignal,
  ): Promise<AuditTimelinePage>
}

export function createAuditExportApiClient(
  options: { fetch?: typeof fetch; cookies?: () => string } = {},
): AuditExportApiClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  async function get(path: string, signal?: AbortSignal): Promise<Response> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await requestFetch(path, {
        credentials: 'same-origin',
        redirect: 'error',
        signal,
        headers: { 'X-CSRF-Token': csrf },
      })
    } catch (error) {
      const converted = ConsoleAPIError.fromTransportFailure(error)
      if (converted === null) throw error
      throw converted
    }
    if (response.status !== 200)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    return response
  }
  return {
    async people(search, signal) {
      const params = new URLSearchParams({ q: search })
      const response = await get(
        `/api/v1/audit-events/people?${params}`,
        signal,
      )
      try {
        const value: unknown = await response.json()
        if (!closedRecord(value, ['items']) || !Array.isArray(value.items))
          throw ConsoleAPIError.invalidResponse()
        return value.items.map((item) => {
          if (
            !closedRecord(item, ['id', 'name']) ||
            typeof item.id !== 'string' ||
            typeof item.name !== 'string'
          )
            throw ConsoleAPIError.invalidResponse()
          return { id: item.id, name: item.name }
        })
      } catch {
        throw ConsoleAPIError.invalidResponse()
      }
    },
    async timeline(query, signal) {
      const params = new URLSearchParams()
      if (query.category) params.set('category', query.category)
      if (query.actor) params.set('actor', query.actor)
      if (query.search) params.set('q', query.search)
      if (query.eventNames.length)
        params.set('eventNames', [...query.eventNames].sort().join(','))
      if (query.cursor) params.set('cursor', query.cursor)
      if (query.eventId !== undefined) params.set('eventId', query.eventId)
      if (query.from) params.set('from', query.from)
      if (query.until) params.set('until', query.until)
      if (query.device) params.set('device', query.device)
      const queryString = params.toString()
      const response = await get(
        `/api/v1/audit-events/timeline${queryString ? `?${queryString}` : ''}`,
        signal,
      )
      let value: unknown
      try {
        value = await response.json()
      } catch {
        throw ConsoleAPIError.invalidResponse()
      }
      if (
        !closedRecord(value, [
          'items',
          'hasMore',
          'windowTruncated',
          'windowToken',
          'nextCursor',
        ]) ||
        !Array.isArray(value.items) ||
        typeof value.hasMore !== 'boolean' ||
        typeof value.windowTruncated !== 'boolean' ||
        typeof value.windowToken !== 'string' ||
        typeof value.nextCursor !== 'string'
      )
        throw ConsoleAPIError.invalidResponse()
      const items = value.items.map((item) => {
        const keys = [
          'id',
          'eventType',
          'actorUserId',
          'actorDeviceId',
          'subjectId',
          'occurredAt',
        ]
        const labels = [
          'actorUserName',
          'actorDeviceName',
          'actorTokenName',
          'actorTokenId',
          'subjectName',
        ]
        const optional = [
          ...labels,
          'subjectKind',
          'changes',
          'exportSummary',
          'localCommandOutcome',
        ]
        if (
          !closedRecord(item, [
            ...keys,
            ...optional.filter((key) => Object.hasOwn(item ?? {}, key)),
          ]) ||
          labels.some(
            (key) => Object.hasOwn(item, key) && typeof item[key] !== 'string',
          ) ||
          (Object.hasOwn(item, 'subjectKind') &&
            !auditSubjectKinds.some((kind) => kind === item.subjectKind)) ||
          (Object.hasOwn(item, 'changes') && !validChanges(item.changes)) ||
          typeof item.id !== 'string' ||
          typeof item.eventType !== 'string' ||
          !['actorUserId', 'actorDeviceId', 'subjectId'].every(
            (key) => item[key] === null || typeof item[key] === 'string',
          ) ||
          typeof item.occurredAt !== 'string' ||
          Number.isNaN(Date.parse(item.occurredAt))
        )
          throw ConsoleAPIError.invalidResponse()
        if (Object.hasOwn(item, 'exportSummary')) {
          const summary = item.exportSummary
          if (
            (item.eventType !== 'export.materialized' &&
              item.eventType !== 'export.downloaded') ||
            !closedRecord(summary, ['kind', 'scope', 'rowCount']) ||
            summary.kind !== 'compliance-posture-devices' ||
            summary.scope !== 'devices' ||
            parseCountValue(summary.rowCount) === null
          )
            throw ConsoleAPIError.invalidResponse()
        }
        if (
          item.eventType === localCommandEventType
            ? item.actorUserId !== null ||
              typeof item.actorDeviceId !== 'string' ||
              item.actorDeviceId !== item.subjectId ||
              !validLocalCommandOutcome(item.localCommandOutcome)
            : Object.hasOwn(item, 'localCommandOutcome')
        )
          throw ConsoleAPIError.invalidResponse()
        return item as unknown as AuditTimelineEvent
      })
      return {
        items,
        hasMore: value.hasMore,
        windowTruncated: value.windowTruncated,
        windowToken: value.windowToken,
        nextCursor: value.nextCursor,
      }
    },
    async list() {
      const response = await get('/api/v1/audit-events/exports')
      try {
        const value = (await response.json()) as unknown
        if (!closedRecord(value, ['items']) || !Array.isArray(value.items))
          throw new Error('invalid history')
        return value.items.map(parseHistoryItem)
      } catch {
        throw ConsoleAPIError.invalidResponse()
      }
    },
    async eventTypes() {
      const response = await get('/api/v1/audit-events/export-event-types')
      try {
        const value = (await response.json()) as unknown
        if (
          !closedRecord(value, ['items']) ||
          !Array.isArray(value.items) ||
          value.items.some((item) => typeof item !== 'string' || item === '')
        )
          throw new Error('invalid event types')
        return value.items
      } catch {
        throw ConsoleAPIError.invalidResponse()
      }
    },
    async downloadArtifact(id) {
      return parseDownloadResponse(
        await get(`/api/v1/audit-events/exports/${encodeURIComponent(id)}`),
      )
    },
    async exportArtifact(request) {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
      let response: Response
      try {
        response = await requestFetch('/api/v1/audit-events/export', {
          method: 'POST',
          credentials: 'same-origin',
          redirect: 'error',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
          body: JSON.stringify(request),
        })
      } catch (error) {
        const converted = ConsoleAPIError.fromTransportFailure(error)
        if (converted === null) throw error
        throw converted
      }
      if (response.status !== 201)
        throw await ConsoleAPIError.fromHTTPResponse(response)
      return parseDownloadResponse(response)
    },
  }
}

async function parseDownloadResponse(
  response: Response,
): Promise<AuditExportDownload> {
  const filename = response.headers
    .get('Content-Disposition')
    ?.match(/filename="([^"]+)"/u)?.[1]
  const digest = response.headers.get('X-BrewMDM-Audit-Evidence-Digest')
  const rowCount = parseCount(response.headers.get('X-BrewMDM-Audit-Row-Count'))
  const maximumRows = parseCount(
    response.headers.get('X-BrewMDM-Audit-Maximum-Rows'),
  )
  const truncated = response.headers.get('X-BrewMDM-Audit-Truncated')
  const expiresAt = response.headers.get('X-BrewMDM-Audit-Expires-At')
  if (
    filename === undefined ||
    digest === null ||
    !/^[0-9a-f]{64}$/u.test(digest) ||
    rowCount === null ||
    maximumRows === null ||
    rowCount > maximumRows ||
    (truncated !== 'true' && truncated !== 'false') ||
    expiresAt === null ||
    Number.isNaN(Date.parse(expiresAt))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    blob: await response.blob(),
    filename,
    digest,
    rowCount,
    maximumRows,
    truncated: truncated === 'true',
    expiresAt,
  }
}

function parseHistoryItem(value: unknown): AuditExportHistoryItem {
  if (
    !closedRecord(value, [
      'id',
      'requestedByUserId',
      'format',
      'scope',
      'rowCount',
      'maximumRows',
      'truncated',
      'state',
      'createdAt',
      'expiresAt',
    ])
  )
    throw new Error('invalid history item')
  if (
    typeof value.id !== 'string' ||
    typeof value.requestedByUserId !== 'string' ||
    (value.format !== 'json' && value.format !== 'csv') ||
    parseScope(value.scope) === null ||
    parseCountValue(value.rowCount) === null ||
    parseCountValue(value.maximumRows) === null ||
    typeof value.truncated !== 'boolean' ||
    (value.state !== 'available' && value.state !== 'expired') ||
    typeof value.createdAt !== 'string' ||
    Number.isNaN(Date.parse(value.createdAt)) ||
    typeof value.expiresAt !== 'string' ||
    Number.isNaN(Date.parse(value.expiresAt))
  )
    throw new Error('invalid history item')
  const scope = parseScope(value.scope)
  if (scope === null) throw new Error('invalid history scope')
  return {
    id: value.id,
    requestedByUserId: value.requestedByUserId,
    format: value.format,
    scope,
    rowCount: value.rowCount,
    maximumRows: value.maximumRows,
    truncated: value.truncated,
    state: value.state,
    createdAt: value.createdAt,
    expiresAt: value.expiresAt,
  } as AuditExportHistoryItem
}

function parseScope(value: unknown): AuditExportRequest['scope'] | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return null
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).some(
      (key) =>
        ![
          'eventTypes',
          'from',
          'until',
          'category',
          'actorId',
          'deviceId',
          'search',
          'windowToken',
          'windowUpper',
          'windowLower',
          'windowTruncated',
        ].includes(key),
    ) ||
    (record.eventTypes !== undefined &&
      (!Array.isArray(record.eventTypes) ||
        record.eventTypes.some((item) => typeof item !== 'string'))) ||
    (record.from !== undefined &&
      (typeof record.from !== 'string' ||
        Number.isNaN(Date.parse(record.from)))) ||
    (record.until !== undefined &&
      (typeof record.until !== 'string' ||
        Number.isNaN(Date.parse(record.until)))) ||
    ['category', 'actorId', 'deviceId', 'search', 'windowToken'].some(
      (key) => record[key] !== undefined && typeof record[key] !== 'string',
    ) ||
    (record.windowTruncated !== undefined &&
      typeof record.windowTruncated !== 'boolean') ||
    ['windowUpper', 'windowLower'].some(
      (key) => record[key] !== undefined && !validBoundary(record[key]),
    )
  )
    return null
  return {
    eventTypes: (record.eventTypes as readonly string[] | undefined) ?? [],
    ...(record.from === undefined ? {} : { from: record.from as string }),
    ...(record.until === undefined ? {} : { until: record.until as string }),
    ...(record.category === undefined
      ? {}
      : { category: record.category as string }),
    ...(record.actorId === undefined
      ? {}
      : { actorId: record.actorId as string }),
    ...(record.deviceId === undefined
      ? {}
      : { deviceId: record.deviceId as string }),
    ...(record.search === undefined ? {} : { search: record.search as string }),
    ...(record.windowToken === undefined
      ? {}
      : { windowToken: record.windowToken as string }),
    ...(record.windowUpper === undefined
      ? {}
      : { windowUpper: record.windowUpper as { at: string; id: string } }),
    ...(record.windowLower === undefined
      ? {}
      : { windowLower: record.windowLower as { at: string; id: string } }),
    ...(record.windowTruncated === undefined
      ? {}
      : { windowTruncated: record.windowTruncated as boolean }),
  }
}

function validChanges(value: unknown): boolean {
  return (
    closedRecord(value, ['before', 'after']) ||
    (closedRecord(value, ['before', 'after', 'field']) &&
      typeof value.field === 'string')
  )
}

function validBoundary(value: unknown): boolean {
  if (!closedRecord(value, ['at', 'id'])) return false
  return (
    typeof value.at === 'string' &&
    !Number.isNaN(Date.parse(value.at)) &&
    typeof value.id === 'string'
  )
}

function closedRecord(
  value: unknown,
  keys: readonly string[],
): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key))
  )
}

function parseCountValue(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? value
    : null
}

function parseCount(value: string | null): number | null {
  if (value === null || !/^(0|[1-9][0-9]*)$/u.test(value)) return null
  const parsed = Number(value)
  return Number.isSafeInteger(parsed) ? parsed : null
}
