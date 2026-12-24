import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export const detailFields = [
  'custodian',
  'assetTag',
  'department',
  'location',
  'notes',
  'purchaseDate',
  'supplier',
  'orderNumber',
  'warrantyEnd',
  'leaseEnd',
  'price',
] as const
export type DetailField = (typeof detailFields)[number]

export type DeviceDetailValues = Readonly<
  Record<DetailField, string | null>
> & {
  /** Free-form tags, changed only through changeTags. */
  readonly tags: readonly string[]
}

export interface AppleBusinessFacts {
  readonly state: 'not_configured' | 'unknown' | 'correlated'
  readonly orgDeviceId: string | null
  readonly productFamily: string | null
  readonly listedAt: string | null
  readonly activationLockLocked: boolean | null
  readonly activationLockType: string | null
  readonly migrationCapable: boolean | null
  readonly migrationStatus: string | null
  readonly migrationDeadline: string | null
  readonly detailObservedAt: string | null
}

export const accessFieldHint =
  'This field is read-only because changing who can manage devices requires fleet-wide access.'

export function readOnlyFieldKeys(value: unknown): string[] {
  if (
    typeof value !== 'object' ||
    value === null ||
    !('readOnlyFields' in value)
  )
    return []
  const fields = value.readOnlyFields
  if (
    !Array.isArray(fields) ||
    new Set(fields).size !== fields.length ||
    !fields.every((field) =>
      [...detailFields, 'tags', 'directory'].includes(field),
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return ['readOnlyFields']
}

export interface DeviceDetails {
  readonly readOnlyFields?: readonly string[]
  readonly deviceId: string
  readonly serialNumber: string | null
  readonly details: DeviceDetailValues
  readonly updatedAt: string | null
  readonly updatedByUserId: string | null
  readonly appleBusiness: AppleBusinessFacts
}

export interface DeviceDetailsInput {
  readonly assetTag: string | null
  readonly department: string | null
  readonly location: string | null
  readonly purchaseDate: string | null
  readonly supplier: string | null
  readonly orderNumber: string | null
  readonly warrantyEnd: string | null
  readonly leaseEnd: string | null
  readonly price: string | null
}

export interface TagsReceipt {
  readonly changed: number
  readonly unchanged: number
  readonly recordedAt: string
}

export type ImportOutcome =
  'change' | 'unchanged' | 'unmatched' | 'conflict' | 'invalid'

export interface ImportRow {
  readonly line: number
  readonly serialNumber: string
  readonly deviceId: string | null
  readonly deviceName: string | null
  readonly outcome: ImportOutcome
  readonly reason: string | null
  readonly changes: readonly {
    readonly field: DetailField
    readonly from: string | null
    readonly to: string | null
  }[]
}

export interface ImportCounts {
  readonly changed: number
  readonly unchanged: number
  readonly unmatched: number
  readonly conflict: number
  readonly invalid: number
}

export interface ImportPreview {
  readonly problem: {
    readonly code: string
    readonly column: string | null
  } | null
  readonly planDigest: string
  readonly counts: ImportCounts
  readonly rows: readonly ImportRow[]
}

export interface ImportReceipt {
  readonly importId: string
  readonly appliedAt: string
  readonly counts: ImportCounts
  readonly replayed: boolean
}

export interface DeviceDetailsClient {
  read(deviceId: string): Promise<DeviceDetails>
  set(
    deviceId: string,
    input: DeviceDetailsInput | { logicalName: string | null },
  ): Promise<void>
  /** Adds and removes tags on one or more devices; a repeat changes nothing. */
  changeTags(
    deviceIds: readonly string[],
    add: readonly string[],
    remove: readonly string[],
  ): Promise<TagsReceipt>
  /** The export as one or more files, each of which an import accepts whole. */
  exportParts(): Promise<readonly string[]>
  previewImport(csv: string): Promise<ImportPreview>
  /** Retry one attempt with the same key and it is applied at most once. */
  applyImport(
    csv: string,
    planDigest: string,
    idempotencyKey: string,
  ): Promise<ImportReceipt>
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u

export function createDeviceDetailsClient(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
): DeviceDetailsClient {
  const requestFetch =
    options.fetch ?? ((input, init) => globalThis.fetch(input, init))
  const cookies = options.cookies ?? (() => document.cookie)
  async function send(
    path: string,
    body?: unknown,
    idempotencyKey?: string,
  ): Promise<Response> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    const headers = new Headers({ 'X-CSRF-Token': csrf })
    if (body !== undefined) headers.set('Content-Type', 'application/json')
    if (idempotencyKey !== undefined)
      headers.set('Idempotency-Key', idempotencyKey)
    let response: Response
    try {
      response = await requestFetch(path, {
        method: body === undefined ? 'GET' : 'POST',
        credentials: 'same-origin',
        redirect: 'error',
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
      })
    } catch {
      throw (
        ConsoleAPIError.fromTransportFailure(new DOMException('failed')) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    return response
  }
  async function json<T>(
    response: Response,
    parse: (value: unknown) => T,
  ): Promise<T> {
    try {
      return parse((await response.json()) as unknown)
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  const details = (deviceId: string) =>
    `/api/v1/devices/${encodeURIComponent(deviceId)}/details`
  return {
    async read(deviceId) {
      return json(await send(details(deviceId)), (value) =>
        parseDetails(value, deviceId),
      )
    },
    async set(deviceId, input) {
      await json(
        await send(details(deviceId), input, crypto.randomUUID()),
        (value) => {
          const record = exactRecord(value, [
            'action',
            'deviceId',
            'subjectId',
            'recordedAt',
            'replayed',
          ])
          if (record.action !== 'details.set' || record.deviceId !== deviceId)
            throw ConsoleAPIError.invalidResponse()
        },
      )
    },
    async changeTags(deviceIds, add, remove) {
      return json(
        await send('/api/v1/device-tags', { deviceIds, add, remove }),
        (value) => {
          const record = exactRecord(value, [
            'changed',
            'unchanged',
            'recordedAt',
          ])
          if (
            !Number.isSafeInteger(record.changed) ||
            !Number.isSafeInteger(record.unchanged) ||
            !timestamp(record.recordedAt)
          )
            throw ConsoleAPIError.invalidResponse()
          return value as TagsReceipt
        },
      )
    },
    async exportParts() {
      const files: string[] = []
      let part = 'first'
      for (;;) {
        const response = await send(
          `/api/v1/device-details/export?part=${part}`,
        )
        files.push(await response.text())
        const next = response.headers.get('X-BrewMDM-Device-Details-Next-Part')
        if (next === null) return files
        // The parts follow the device id, so one that does not advance would
        // repeat devices without end.
        if (!uuid.test(next) || (part !== 'first' && next <= part))
          throw ConsoleAPIError.invalidResponse()
        part = next
      }
    },
    async previewImport(csv) {
      return json(
        await send('/api/v1/device-details/import/preview', { csv }),
        parsePreview,
      )
    },
    async applyImport(csv, planDigest, idempotencyKey) {
      return json(
        await send(
          '/api/v1/device-details/import',
          { csv, planDigest },
          idempotencyKey,
        ),
        (value) => {
          const record = exactRecord(value, [
            'importId',
            'appliedAt',
            'counts',
            'replayed',
          ])
          if (
            typeof record.importId !== 'string' ||
            !timestamp(record.appliedAt) ||
            typeof record.replayed !== 'boolean'
          )
            throw ConsoleAPIError.invalidResponse()
          return {
            importId: record.importId,
            appliedAt: record.appliedAt,
            counts: parseCounts(record.counts),
            replayed: record.replayed,
          }
        },
      )
    },
  }
}

function parseDetails(value: unknown, deviceId: string): DeviceDetails {
  const record = exactRecord(value, [
    'deviceId',
    'serialNumber',
    'details',
    'updatedAt',
    'updatedByUserId',
    'appleBusiness',
    ...readOnlyFieldKeys(value),
  ])
  const { tags, ...details } = exactRecord(record.details, [
    ...detailFields,
    'tags',
  ])
  const apple = exactRecord(record.appleBusiness, [
    'state',
    'orgDeviceId',
    'productFamily',
    'listedAt',
    'activationLockLocked',
    'activationLockType',
    'migrationCapable',
    'migrationStatus',
    'migrationDeadline',
    'detailObservedAt',
  ])
  const { state, activationLockLocked, migrationCapable, ...facts } = apple
  if (
    record.deviceId !== deviceId ||
    ![
      record.serialNumber,
      record.updatedAt,
      record.updatedByUserId,
      ...Object.values(details),
      ...Object.values(facts),
    ].every((entry) => entry === null || typeof entry === 'string') ||
    !Array.isArray(tags) ||
    !tags.every((tag) => typeof tag === 'string') ||
    !['not_configured', 'unknown', 'correlated'].includes(state as string) ||
    ![activationLockLocked, migrationCapable].every(
      (entry) => entry === null || typeof entry === 'boolean',
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return value as DeviceDetails
}

function parsePreview(value: unknown): ImportPreview {
  const record = exactRecord(value, ['problem', 'planDigest', 'counts', 'rows'])
  if (record.problem !== null) {
    const problem = exactRecord(record.problem, ['code', 'column'])
    if (typeof problem.code !== 'string' || !nullableString(problem.column))
      throw ConsoleAPIError.invalidResponse()
  }
  if (typeof record.planDigest !== 'string' || !Array.isArray(record.rows))
    throw ConsoleAPIError.invalidResponse()
  for (const entry of record.rows) {
    const row = exactRecord(entry, [
      'line',
      'serialNumber',
      'deviceId',
      'deviceName',
      'outcome',
      'reason',
      'changes',
    ])
    if (
      !Number.isSafeInteger(row.line) ||
      typeof row.serialNumber !== 'string' ||
      !nullableString(row.deviceId) ||
      !nullableString(row.deviceName) ||
      !['change', 'unchanged', 'unmatched', 'conflict', 'invalid'].includes(
        row.outcome as string,
      ) ||
      !nullableString(row.reason) ||
      !Array.isArray(row.changes)
    )
      throw ConsoleAPIError.invalidResponse()
    for (const changed of row.changes) {
      const change = exactRecord(changed, ['field', 'from', 'to'])
      if (
        !detailFields.includes(change.field as DetailField) ||
        !nullableString(change.from) ||
        !nullableString(change.to)
      )
        throw ConsoleAPIError.invalidResponse()
    }
  }
  parseCounts(record.counts)
  return value as ImportPreview
}

function parseCounts(value: unknown): ImportCounts {
  const record = exactRecord(value, [
    'changed',
    'unchanged',
    'unmatched',
    'conflict',
    'invalid',
  ])
  if (
    !Object.values(record).every(
      (entry) => Number.isSafeInteger(entry) && (entry as number) >= 0,
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return value as ImportCounts
}

function exactRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== keys.length ||
    keys.some((key) => !(key in record))
  )
    throw ConsoleAPIError.invalidResponse()
  return record
}

function nullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}

function timestamp(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
}
