import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface MaterializedExport {
  readonly id: string
  readonly model: ExportModel
  readonly sourceAt: string
  readonly rowCount: number
  readonly createdAt: string
  readonly expiresAt: string
}

export interface ExportHistoryItem {
  readonly id: string
  readonly requestedByUserId: string
  readonly model: ExportModel
  readonly rowCount: number
  readonly state: 'available' | 'expired'
  readonly createdAt: string
  readonly expiresAt: string
}

export type ExportModel =
  | 'devices'
  | 'installed-packages'
  | 'package-rollups'
  | 'licences'
  | 'operations-outcomes'
  | 'policy-revisions'
  | 'vulnerability-findings'
  | 'compliance-posture-devices'

export const matchingExportModels = {
  devices: {
    path: '/api/v1/devices',
    label: 'Agent device inventory',
    capability: 'fleet.read',
  },
  packages: {
    path: '/api/v1/inventory/homebrew/package-rollups',
    label: 'Packages',
    capability: 'fleet.read',
  },
  operations: {
    path: '/api/v1/operations',
    label: 'Operations',
    capability: 'operations.read',
  },
  people: {
    path: '/api/v1/directory-users/search',
    label: 'Assigned users',
    capability: 'fleet.metadata.read',
  },
  groups: {
    path: '/api/v1/device-groups',
    label: 'Groups',
    capability: 'device-groups.read',
  },
} as const

export type MatchingExportModel = keyof typeof matchingExportModels

export interface MatchingExportInput {
  readonly model: MatchingExportModel
  readonly columns?: readonly string[]
  readonly query?: string
  readonly peopleSearch?: string
}

export interface MatchingExport {
  readonly blob: Blob
  readonly rows: number
  readonly capped: boolean
}

export interface ExportApiClient {
  matching(
    input: MatchingExportInput,
    signal?: AbortSignal,
  ): Promise<MatchingExport>
  create(model: ExportModel): Promise<MaterializedExport>
  list(): Promise<readonly ExportHistoryItem[]>
  download(id: string, format: 'json' | 'csv'): Promise<Blob>
}

export function createExportApiClient(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
    readonly idempotencyKey?: () => string
  } = {},
): ExportApiClient {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  const key = options.idempotencyKey ?? (() => crypto.randomUUID())
  return {
    async matching(input, signal) {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
      const { path } = matchingExportModels[input.model]
      const headers = new Headers({ Accept: 'text/csv', 'X-CSRF-Token': csrf })
      if (input.columns !== undefined)
        headers.set('BrewMDM-Export-Columns', input.columns.join(','))
      const people = input.model === 'people'
      if (people) headers.set('Content-Type', 'application/json')
      const query = people || !input.query ? '' : `?${input.query}`
      let response: Response
      try {
        response = await request(`${path}${query}`, {
          method: people ? 'POST' : 'GET',
          credentials: 'same-origin',
          redirect: 'error',
          headers,
          signal,
          body: people
            ? JSON.stringify({ search: input.peopleSearch ?? '' })
            : undefined,
        })
      } catch (error) {
        throw (
          ConsoleAPIError.fromTransportFailure(error) ??
          ConsoleAPIError.invalidResponse()
        )
      }
      if (response.status !== 200)
        throw await ConsoleAPIError.fromHTTPResponse(response)
      const count = response.headers.get('BrewMDM-Export-Rows')
      const capped = response.headers.get('BrewMDM-Export-Capped')
      if (
        response.headers.get('Content-Type')?.toLowerCase() !== 'text/csv' ||
        count === null ||
        !/^\d+$/.test(count) ||
        !positiveOrZero(Number(count)) ||
        (capped !== 'true' && capped !== 'false')
      )
        throw ConsoleAPIError.invalidResponse()
      return {
        blob: await response.blob(),
        rows: Number(count),
        capped: capped === 'true',
      }
    },
    async list() {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
      let response: Response
      try {
        response = await request('/api/v1/exports', {
          headers: { 'X-CSRF-Token': csrf },
        })
      } catch (error) {
        throw (
          ConsoleAPIError.fromTransportFailure(error) ??
          ConsoleAPIError.invalidResponse()
        )
      }
      if (response.status !== 200)
        throw await ConsoleAPIError.fromHTTPResponse(response)
      try {
        const value = (await response.json()) as unknown
        if (value === null || typeof value !== 'object' || Array.isArray(value))
          throw new Error('invalid history')
        const record = value as Record<string, unknown>
        if (Object.keys(record).length !== 1 || !Array.isArray(record.items))
          throw new Error('invalid history')
        return record.items.map(parseHistoryItem)
      } catch {
        throw ConsoleAPIError.invalidResponse()
      }
    },
    async create(model) {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
      let response: Response
      try {
        response = await request('/api/v1/exports', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrf,
            'Idempotency-Key': key(),
          },
          body: JSON.stringify({ model }),
        })
      } catch (error) {
        throw (
          ConsoleAPIError.fromTransportFailure(error) ??
          ConsoleAPIError.invalidResponse()
        )
      }
      if (response.status !== 201)
        throw await ConsoleAPIError.fromHTTPResponse(response)
      try {
        return parseExport((await response.json()) as unknown)
      } catch {
        throw ConsoleAPIError.invalidResponse()
      }
    },
    async download(id, format) {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
      let response: Response
      try {
        response = await request(
          `/api/v1/exports/${encodeURIComponent(id)}/${format}`,
          { headers: { 'X-CSRF-Token': csrf } },
        )
      } catch (error) {
        throw (
          ConsoleAPIError.fromTransportFailure(error) ??
          ConsoleAPIError.invalidResponse()
        )
      }
      if (response.status !== 200)
        throw await ConsoleAPIError.fromHTTPResponse(response)
      const expected = format === 'csv' ? 'text/csv' : 'application/json'
      if (response.headers.get('Content-Type')?.toLowerCase() !== expected)
        throw ConsoleAPIError.invalidResponse()
      return response.blob()
    },
  }
}

function parseHistoryItem(value: unknown): ExportHistoryItem {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw new Error('invalid history item')
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== 7 ||
    typeof record.id !== 'string' ||
    typeof record.requestedByUserId !== 'string' ||
    !exportModel(record.model) ||
    !positiveOrZero(record.rowCount) ||
    (record.state !== 'available' && record.state !== 'expired') ||
    !timestamp(record.createdAt) ||
    !timestamp(record.expiresAt)
  )
    throw new Error('invalid history item')
  return record as unknown as ExportHistoryItem
}

function parseExport(value: unknown): MaterializedExport {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw new Error('invalid export')
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== 6 ||
    typeof record.id !== 'string' ||
    !exportModel(record.model) ||
    !timestamp(record.sourceAt) ||
    !positiveOrZero(record.rowCount) ||
    !timestamp(record.createdAt) ||
    !timestamp(record.expiresAt)
  )
    throw new Error('invalid export')
  return {
    id: record.id,
    model: record.model,
    sourceAt: record.sourceAt,
    rowCount: record.rowCount,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
  }
}

function exportModel(value: unknown): value is ExportModel {
  return (
    value === 'devices' ||
    value === 'installed-packages' ||
    value === 'package-rollups' ||
    value === 'licences' ||
    value === 'operations-outcomes' ||
    value === 'policy-revisions' ||
    value === 'compliance-posture-devices' ||
    value === 'vulnerability-findings'
  )
}

function timestamp(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}
function positiveOrZero(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

/** Why an export was not made. A second try cannot help one that is too large. */
export function createErrorMessage(error: unknown): string {
  if (!(error instanceof ConsoleAPIError))
    return 'The export service is unavailable. Try again.'
  return error.cause.kind === 'http-status' && error.cause.status === 413
    ? 'This export is larger than the largest file an export can be.'
    : `${consoleAPIErrorMessage(error)} Try again.`
}
