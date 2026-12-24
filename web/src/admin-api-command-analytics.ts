import { readCSRFCookie } from './lib/csrf-cookie.ts'
export const commandAnalytics = '/api/v1/command-analytics'
export const commandAnalyticsExport = '/api/v1/command-analytics/exports'
export const commandAnalyticsUserOriginControl = `${commandAnalytics}/user-origin/control`

export const commandAnalyticsFleet = `${commandAnalytics}/fleet`

export function commandAnalyticsDevice(deviceID: string) {
  return `${commandAnalytics}/devices/${encodeURIComponent(deviceID)}`
}

export interface CommandAnalyticsCounter {
  readonly subcommand: CommandAnalyticsSubcommand
  readonly argumentShape: CommandAnalyticsArgumentShape
  readonly invocationCount: number
  readonly lastRunAt: string
}

export type CommandAnalyticsSubcommand =
  | 'analytics'
  | 'autoremove'
  | 'cleanup'
  | 'commands'
  | 'config'
  | 'deps'
  | 'desc'
  | 'doctor'
  | 'fetch'
  | 'gist-logs'
  | 'home'
  | 'info'
  | 'install'
  | 'leaves'
  | 'link'
  | 'list'
  | 'log'
  | 'migrate'
  | 'missing'
  | 'outdated'
  | 'pin'
  | 'postinstall'
  | 'reinstall'
  | 'search'
  | 'services'
  | 'tap'
  | 'tap-info'
  | 'uninstall'
  | 'unlink'
  | 'unpin'
  | 'untap'
  | 'update'
  | 'upgrade'
  | 'uses'
  | 'other'

export type CommandAnalyticsArgumentShape =
  'none' | 'single-package' | 'multiple-packages' | 'flags-only' | 'mixed'

export interface CommandAnalyticsWindow {
  readonly startedAt: string
  readonly endedAt: string
  readonly truncated: boolean
  readonly counters: readonly CommandAnalyticsCounter[]
}

export interface CommandAnalyticsDevice {
  readonly deviceId: string
  readonly windows: readonly CommandAnalyticsWindow[]
  readonly userOrigin: CommandAnalyticsUserOrigin
}
export type CommandAnalyticsUserOriginStatus =
  | 'owner-disabled'
  | 'external-manager-present'
  | 'collision-check-unavailable'
  | 'shim-absent'
  | 'shim-invalid'
  | 'handoff-unavailable'
  | 'no-current-user-window'
  | 'available'
export interface CommandAnalyticsUserOrigin {
  readonly status: CommandAnalyticsUserOriginStatus
  readonly statusAcceptedAt: string | null
  readonly windowAcceptedAt: string | null
  readonly window: CommandAnalyticsWindow | null
}

export interface CommandAnalyticsFleetDevice {
  readonly deviceId: string
  readonly truncated: boolean
  readonly counters: readonly CommandAnalyticsCounter[]
}

export interface CommandAnalyticsFleet {
  readonly devices: readonly CommandAnalyticsFleetDevice[]
}

export interface CommandAnalyticsClient {
  readonly device: (deviceID: string) => Promise<CommandAnalyticsDevice>
  readonly fleet: (deviceID?: string) => Promise<CommandAnalyticsFleet>
  readonly exportDevice: (deviceID: string) => Promise<Blob>
  readonly setUserOriginEnabled: (enabled: boolean) => Promise<void>
  readonly userOriginEnabled: () => Promise<boolean>
}

export function createCommandAnalyticsClient(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
): CommandAnalyticsClient {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  return {
    async userOriginEnabled() {
      return requestJSON(
        request,
        commandAnalyticsUserOriginControl,
        parseUserOriginControl,
        cookies,
      )
    },
    async device(deviceID) {
      return requestJSON(
        request,
        commandAnalyticsDevice(deviceID),
        parseDevice,
        cookies,
      )
    },
    async fleet(deviceID) {
      const path = deviceID
        ? `${commandAnalyticsFleet}?deviceId=${encodeURIComponent(deviceID)}`
        : commandAnalyticsFleet
      return requestJSON(request, path, parseFleet, cookies)
    },
    async exportDevice(deviceID) {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw requestError()
      let response: Response
      try {
        response = await request(commandAnalyticsExport, {
          method: 'POST',
          credentials: 'same-origin',
          redirect: 'error',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrf,
          },
          body: JSON.stringify({
            format: 'json',
            scope: { deviceIds: [deviceID] },
          }),
        })
      } catch (error) {
        throw requestError()
      }
      if (response.status !== 201) throw requestError()
      return response.blob()
    },
    async setUserOriginEnabled(enabled) {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw requestError()
      let response: Response
      try {
        response = await request(commandAnalyticsUserOriginControl, {
          method: 'PUT',
          credentials: 'same-origin',
          redirect: 'error',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': csrf,
          },
          body: JSON.stringify({ enabled }),
        })
      } catch {
        throw requestError()
      }
      if (response.status !== 204) throw requestError()
    },
  }
}

async function requestJSON<T>(
  request: typeof fetch,
  path: string,
  parser: (value: unknown) => T,
  cookies: () => string,
): Promise<T> {
  const csrf = readCSRFCookie(cookies())
  if (csrf === null) throw requestError()
  let response: Response
  try {
    response = await request(path, {
      ...(path === commandAnalyticsUserOriginControl
        ? { cache: 'no-store' as const }
        : {}),
      credentials: 'same-origin',
      headers: { 'X-CSRF-Token': csrf },
    })
  } catch (error) {
    throw requestError()
  }
  if (response.status !== 200) throw requestError()
  try {
    return parser((await response.json()) as unknown)
  } catch {
    throw requestError()
  }
}

export function parseCommandAnalyticsDevice(
  value: unknown,
): CommandAnalyticsDevice {
  return parseDevice(value)
}

export function parseCommandAnalyticsFleet(
  value: unknown,
): CommandAnalyticsFleet {
  return parseFleet(value)
}

function parseUserOriginControl(value: unknown): boolean {
  const record = closedRecord(value, ['enabled'])
  if (typeof record.enabled !== 'boolean') invalidResponse()
  return record.enabled
}

function parseDevice(value: unknown): CommandAnalyticsDevice {
  const record = closedRecord(value, ['deviceId', 'windows', 'userOrigin'])
  if (!deviceID(record.deviceId) || !Array.isArray(record.windows))
    invalidResponse()
  return {
    deviceId: record.deviceId,
    windows: record.windows.map(parseWindow),
    userOrigin: parseUserOrigin(record.userOrigin),
  }
}
function parseUserOrigin(value: unknown): CommandAnalyticsUserOrigin {
  const record = closedRecord(value, [
    'status',
    'statusAcceptedAt',
    'windowAcceptedAt',
    'window',
  ])
  if (
    !userOriginStatus(record.status) ||
    (record.statusAcceptedAt !== null && !timestamp(record.statusAcceptedAt)) ||
    (record.windowAcceptedAt !== null && !timestamp(record.windowAcceptedAt)) ||
    (record.window !== null && typeof record.window !== 'object')
  )
    invalidResponse()
  return {
    status: record.status,
    statusAcceptedAt: record.statusAcceptedAt,
    windowAcceptedAt: record.windowAcceptedAt,
    window: record.window === null ? null : parseWindow(record.window),
  }
}

function userOriginStatus(
  value: unknown,
): value is CommandAnalyticsUserOriginStatus {
  return (
    typeof value === 'string' &&
    [
      'owner-disabled',
      'external-manager-present',
      'collision-check-unavailable',
      'shim-absent',
      'shim-invalid',
      'handoff-unavailable',
      'no-current-user-window',
      'available',
    ].includes(value)
  )
}

function parseFleet(value: unknown): CommandAnalyticsFleet {
  const record = closedRecord(value, ['devices'])
  if (!Array.isArray(record.devices)) invalidResponse()
  return { devices: record.devices.map(parseFleetDevice) }
}

function parseWindow(value: unknown): CommandAnalyticsWindow {
  const record = closedRecord(value, [
    'startedAt',
    'endedAt',
    'truncated',
    'counters',
  ])
  if (
    !timestamp(record.startedAt) ||
    !timestamp(record.endedAt) ||
    typeof record.truncated !== 'boolean' ||
    !Array.isArray(record.counters)
  )
    invalidResponse()
  return {
    startedAt: record.startedAt,
    endedAt: record.endedAt,
    truncated: record.truncated,
    counters: record.counters.map(parseCounter),
  }
}

function parseFleetDevice(value: unknown): CommandAnalyticsFleetDevice {
  const record = closedRecord(value, ['deviceId', 'truncated', 'counters'])
  if (
    !deviceID(record.deviceId) ||
    typeof record.truncated !== 'boolean' ||
    !Array.isArray(record.counters)
  )
    invalidResponse()
  return {
    deviceId: record.deviceId,
    truncated: record.truncated,
    counters: record.counters.map(parseCounter),
  }
}

function parseCounter(value: unknown): CommandAnalyticsCounter {
  const record = closedRecord(value, [
    'subcommand',
    'argumentShape',
    'invocationCount',
    'lastRunAt',
  ])
  if (
    !subcommand(record.subcommand) ||
    !argumentShape(record.argumentShape) ||
    !positiveCount(record.invocationCount) ||
    !timestamp(record.lastRunAt)
  )
    invalidResponse()
  return {
    subcommand: record.subcommand,
    argumentShape: record.argumentShape,
    invocationCount: record.invocationCount,
    lastRunAt: record.lastRunAt,
  }
}

function closedRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    invalidResponse()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== keys.length ||
    keys.some((key) => !(key in record))
  )
    invalidResponse()
  return record
}

function deviceID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(
      value,
    )
  )
}

function timestamp(value: unknown): value is string {
  if (typeof value !== 'string') return false
  const match =
    /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u.exec(
      value,
    )
  if (match === null || Number.isNaN(Date.parse(value))) return false
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number)
  return (
    month >= 1 &&
    month <= 12 &&
    day >= 1 &&
    day <= new Date(Date.UTC(year, month, 0)).getUTCDate() &&
    hour <= 23 &&
    minute <= 59 &&
    second <= 59
  )
}

function positiveCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}

const subcommands = new Set<CommandAnalyticsSubcommand>([
  'analytics',
  'autoremove',
  'cleanup',
  'commands',
  'config',
  'deps',
  'desc',
  'doctor',
  'fetch',
  'gist-logs',
  'home',
  'info',
  'install',
  'leaves',
  'link',
  'list',
  'log',
  'migrate',
  'missing',
  'outdated',
  'pin',
  'postinstall',
  'reinstall',
  'search',
  'services',
  'tap',
  'tap-info',
  'uninstall',
  'unlink',
  'unpin',
  'untap',
  'update',
  'upgrade',
  'uses',
  'other',
])

const argumentShapes = new Set<CommandAnalyticsArgumentShape>([
  'none',
  'single-package',
  'multiple-packages',
  'flags-only',
  'mixed',
])

function subcommand(value: unknown): value is CommandAnalyticsSubcommand {
  return (
    typeof value === 'string' &&
    subcommands.has(value as CommandAnalyticsSubcommand)
  )
}

function argumentShape(value: unknown): value is CommandAnalyticsArgumentShape {
  return (
    typeof value === 'string' &&
    argumentShapes.has(value as CommandAnalyticsArgumentShape)
  )
}

function invalidResponse(): never {
  throw new Error('invalid command analytics response')
}

function requestError(): Error {
  return new Error('command analytics request failed')
}
