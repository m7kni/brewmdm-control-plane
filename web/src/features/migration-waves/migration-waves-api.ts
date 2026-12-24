import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export const waveStates = ['waiting', 'moved', 'failed'] as const
export type WaveState = (typeof waveStates)[number]

// The server's closed vocabularies. An unknown word fails the parse, because
// the console would have nothing true to say about it.
export const waveReasons = [
  'several-enrolments',
  'managed-migration',
  'automated-enrolment',
  'enrolled-by-hand',
  'apple-reported-failure',
  'enrolment-refused',
  'apple-refused-request',
  'apple-request-unconfirmed',
  'profile-assignment-failed',
  'deadline-passed',
  'apple-state-unknown',
  'not-in-apple-business',
  'migrating',
  'scheduled',
  'no-enrolment-profile',
  'assigned-awaiting-enrolment',
  'not-eligible-for-managed-migration',
  'not-scheduled',
] as const
export type WaveReason = (typeof waveReasons)[number]

export const waveFlags = ['expected-automated', 'agent-installed'] as const
export type WaveFlag = (typeof waveFlags)[number]

export const waveSetups = ['held', 'ready', 'incomplete'] as const
export type WaveSetup = (typeof waveSetups)[number]

export const readinessItems = [
  'apple-business',
  'automated-enrolment-token',
  'push-certificate',
  'enrolment-profile',
  'apps-and-books',
] as const
export type ReadinessItemName = (typeof readinessItems)[number]

export const readinessStatuses = ['ok', 'warning', 'blocker'] as const
export type ReadinessStatus = (typeof readinessStatuses)[number]

export const readinessCauses = [
  'not-connected',
  'never-read',
  'read-stale',
  'missing',
  'expired',
  'expires-soon',
  'profile-missing',
  'profile-does-not-hold',
] as const
export type ReadinessCause = (typeof readinessCauses)[number]

export const scheduleObstacles = [
  'apple-state-unknown',
  'not-in-apple-business',
  'already-requested',
  'migration-pending',
  'assigned-here',
  'not-eligible-for-managed-migration',
  'no-pending-migration',
  'already-moved',
] as const
export type ScheduleObstacle = (typeof scheduleObstacles)[number]

export const waveActivityTypes = [
  'schedule',
  'change-deadline',
  'cancel',
] as const
export type WaveActivityType = (typeof waveActivityTypes)[number]

export const waveActivityOutcomes = ['submitted', 'refused', 'unknown'] as const
export type WaveActivityOutcome = (typeof waveActivityOutcomes)[number]

export const invalidCauses = [
  'serial-number-missing',
  'serial-number-too-long',
  'serial-number-not-printable',
  'note-too-long',
  'note-not-printable',
] as const
export type InvalidCause = (typeof invalidCauses)[number]

export interface MigrationWave {
  readonly id: string
  readonly name: string
  readonly note: string | null
  readonly plannedDeadline: string | null
  readonly revision: number
  readonly createdAt: string
  readonly updatedAt: string
  readonly closedAt: string | null
}

export interface MigrationWaveSummary extends MigrationWave {
  readonly deviceCount: number
  readonly counts: Readonly<Record<WaveState, number>>
}

export interface ReadinessItem {
  readonly item: ReadinessItemName
  readonly platform: string | null
  readonly status: ReadinessStatus
  readonly cause: ReadinessCause | null
  readonly observedAt: string | null
}

/** The devices one kind of request to Apple can be made for now. */
export interface AvailableDevices {
  readonly available: number
  readonly unavailable: number
  readonly obstacles: readonly {
    readonly obstacle: ScheduleObstacle
    readonly count: number
  }[]
}

export interface MigrationWaveDetail extends MigrationWaveSummary {
  readonly reasons: readonly {
    readonly state: WaveState
    readonly reason: WaveReason
    readonly count: number
  }[]
  readonly readiness: {
    readonly items: readonly ReadinessItem[]
    readonly schedulable: AvailableDevices
    readonly manageable: AvailableDevices
    /** This service's ID in Apple Business, or null when not connected. */
    readonly serverId: string | null
  }
}

export interface MigrationWaveDevice {
  readonly serialNumber: string
  readonly note: string | null
  readonly addedAt: string
  readonly productFamily: string | null
  readonly state: WaveState
  readonly reason: WaveReason
  readonly flags: readonly WaveFlag[]
  readonly setup: WaveSetup | null
  readonly enrolmentId: string | null
  readonly movedAt: string | null
  readonly deadline: string | null
  readonly refusal: { readonly stage: string; readonly cause: string } | null
  readonly appleCause: string | null
  readonly appleObservedAt: string | null
}

/** A device of the synced Apple Business list that could join a wave. */
export interface AppleBusinessDevice {
  readonly serialNumber: string
  readonly productFamily: string | null
  readonly assignedHere: boolean
}

export interface AppleBusinessDevicePage {
  /** The last complete read of the list, or null when there has been none. */
  readonly observedAt: string | null
  readonly devices: readonly AppleBusinessDevice[]
  readonly nextCursor: string | null
}

export interface WaveLine {
  readonly line: number
  readonly serialNumber: string
}

export interface AddDevicesResult {
  readonly applied: boolean
  readonly added: readonly WaveLine[]
  readonly alreadyInWave: readonly WaveLine[]
  readonly inOtherWave: readonly (WaveLine & {
    readonly waveId: string
    readonly waveName: string
  })[]
  readonly invalid: readonly (WaveLine & { readonly cause: InvalidCause })[]
}

export interface WaveActivityRequest {
  readonly type: WaveActivityType
  readonly deadline: string | null
  readonly confirmedServerId: string
  readonly expectedRevision: number
}

/** What one request did. A wave larger than one Apple request takes several. */
export interface WaveActivityResult {
  /** Null when no device of the wave was ready for the request. */
  readonly activity: {
    readonly outcome: WaveActivityOutcome
    readonly cause: string | null
  } | null
  readonly submittedDevices: number
  readonly remainingDevices: number
  readonly skipped: readonly {
    readonly reason: ScheduleObstacle
    readonly count: number
  }[]
}

export interface WaveDetails {
  readonly name: string
  readonly note: string | null
  readonly plannedDeadline: string | null
}

export interface DeviceFilter {
  readonly state?: WaveState
  readonly reason?: WaveReason
}

const wavesPath = '/api/v1/mdm/migration-waves'
const uuidPattern = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u

// Enough pages for the most devices a wave can hold, and for years of closed
// waves; a longer list stops here rather than following cursors for ever.
const pageLimit = 20

type Json = Readonly<Record<string, unknown>>

function record(value: unknown): Json {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  return value as Json
}

function list<T>(value: unknown, parse: (item: unknown) => T): readonly T[] {
  if (!Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  return value.map(parse)
}

function text(value: unknown): string {
  if (typeof value !== 'string') throw ConsoleAPIError.invalidResponse()
  return value
}

function count(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0)
    throw ConsoleAPIError.invalidResponse()
  return value
}

function time(value: unknown): string {
  const moment = text(value)
  if (!Number.isFinite(Date.parse(moment)))
    throw ConsoleAPIError.invalidResponse()
  return moment
}

function uuid(value: unknown): string {
  const id = text(value)
  if (!uuidPattern.test(id)) throw ConsoleAPIError.invalidResponse()
  return id
}

function nullable<T>(value: unknown, parse: (item: unknown) => T): T | null {
  return value === null ? null : parse(value)
}

function word<T extends string>(words: readonly T[], value: unknown): T {
  const found = words.find((item) => item === value)
  if (found === undefined) throw ConsoleAPIError.invalidResponse()
  return found
}

function parseWave(value: unknown): MigrationWave {
  const wave = record(value)
  return {
    id: uuid(wave.id),
    name: text(wave.name),
    note: nullable(wave.note, text),
    plannedDeadline: nullable(wave.plannedDeadline, time),
    revision: count(wave.revision),
    createdAt: time(wave.createdAt),
    updatedAt: time(wave.updatedAt),
    closedAt: nullable(wave.closedAt, time),
  }
}

function parseSummary(value: unknown): MigrationWaveSummary {
  const wave = record(value)
  const counts = record(wave.counts)
  return {
    ...parseWave(wave),
    deviceCount: count(wave.deviceCount),
    counts: {
      waiting: count(counts.waiting),
      moved: count(counts.moved),
      failed: count(counts.failed),
    },
  }
}

function parseAvailable(value: unknown): AvailableDevices {
  const devices = record(value)
  return {
    available: count(devices.available),
    unavailable: count(devices.unavailable),
    obstacles: list(devices.obstacles, (item) => {
      const row = record(item)
      return {
        obstacle: word(scheduleObstacles, row.obstacle),
        count: count(row.count),
      }
    }),
  }
}

function parseActivityResult(value: unknown): WaveActivityResult {
  const result = record(value)
  return {
    activity: nullable(result.activity, (item) => {
      const activity = record(item)
      return {
        outcome: word(waveActivityOutcomes, activity.outcome),
        cause: nullable(activity.cause, text),
      }
    }),
    submittedDevices: count(result.submittedDevices),
    remainingDevices: count(result.remainingDevices),
    skipped: list(result.skipped, (item) => {
      const row = record(item)
      return {
        reason: word(scheduleObstacles, row.reason),
        count: count(row.count),
      }
    }),
  }
}

function parseDetail(value: unknown): MigrationWaveDetail {
  const wave = record(value)
  const readiness = record(wave.readiness)
  return {
    ...parseSummary(wave),
    reasons: list(wave.reasons, (item) => {
      const row = record(item)
      return {
        state: word(waveStates, row.state),
        reason: word(waveReasons, row.reason),
        count: count(row.count),
      }
    }),
    readiness: {
      items: list(readiness.items, (item) => {
        const row = record(item)
        return {
          item: word(readinessItems, row.item),
          platform: nullable(row.platform, text),
          status: word(readinessStatuses, row.status),
          cause: nullable(row.cause, (cause) => word(readinessCauses, cause)),
          observedAt: nullable(row.observedAt, time),
        }
      }),
      schedulable: parseAvailable(readiness.schedulable),
      manageable: parseAvailable(readiness.manageable),
      serverId: nullable(readiness.serverId, text),
    },
  }
}

function parseDevice(value: unknown): MigrationWaveDevice {
  const device = record(value)
  return {
    serialNumber: text(device.serialNumber),
    note: nullable(device.note, text),
    addedAt: time(device.addedAt),
    productFamily: nullable(device.productFamily, text),
    state: word(waveStates, device.state),
    reason: word(waveReasons, device.reason),
    flags: list(device.flags, (flag) => word(waveFlags, flag)),
    setup: nullable(device.setup, (setup) => word(waveSetups, setup)),
    enrolmentId: nullable(device.enrolmentId, uuid),
    movedAt: nullable(device.movedAt, time),
    deadline: nullable(device.deadline, time),
    refusal: nullable(device.refusal, (item) => {
      const refusal = record(item)
      return { stage: text(refusal.stage), cause: text(refusal.cause) }
    }),
    appleCause: nullable(device.appleCause, text),
    appleObservedAt: nullable(device.appleObservedAt, time),
  }
}

function parseAppleDevice(value: unknown): AppleBusinessDevice {
  const device = record(value)
  if (typeof device.assignedHere !== 'boolean')
    throw ConsoleAPIError.invalidResponse()
  return {
    serialNumber: text(device.serialNumber),
    productFamily: nullable(device.productFamily, text),
    assignedHere: device.assignedHere,
  }
}

function parseLine(value: unknown): WaveLine {
  const row = record(value)
  return { line: count(row.line), serialNumber: text(row.serialNumber) }
}

function parseAddResult(value: unknown): AddDevicesResult {
  const result = record(value)
  if (typeof result.applied !== 'boolean')
    throw ConsoleAPIError.invalidResponse()
  return {
    applied: result.applied,
    added: list(result.added, parseLine),
    alreadyInWave: list(result.alreadyInWave, parseLine),
    inOtherWave: list(result.inOtherWave, (item) => {
      const row = record(item)
      return {
        ...parseLine(row),
        waveId: uuid(row.waveId),
        waveName: text(row.waveName),
      }
    }),
    invalid: list(result.invalid, (item) => ({
      ...parseLine(item),
      cause: word(invalidCauses, record(item).cause),
    })),
  }
}

type Options = {
  readonly fetch?: typeof fetch
  readonly cookies?: () => string
}

export function createMigrationWavesApi(options: Options = {}) {
  const cookies = options.cookies ?? (() => document.cookie)

  async function send(
    path: string,
    init: {
      readonly method?: 'POST' | 'PUT'
      readonly body?: string
      readonly type?: string
      readonly signal?: AbortSignal
    } = {},
  ): Promise<Json> {
    const { method = 'GET', body, type = 'application/json', signal } = init
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await (options.fetch ?? fetch)(path, {
        method,
        body,
        signal,
        headers:
          body === undefined
            ? { 'X-CSRF-Token': csrf }
            : { 'X-CSRF-Token': csrf, 'Content-Type': type },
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
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    let value: unknown
    try {
      value = await response.json()
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
    return record(value)
  }

  async function every<T>(
    path: string,
    query: URLSearchParams,
    member: string,
    parse: (item: unknown) => T,
    signal?: AbortSignal,
  ): Promise<readonly T[]> {
    const items: T[] = []
    for (let page = 0; page < pageLimit; page += 1) {
      const search = query.toString()
      const value = await send(search === '' ? path : `${path}?${search}`, {
        signal,
      })
      items.push(...list(value[member], parse))
      const cursor = nullable(value.nextCursor, text)
      if (cursor === null) break
      query.set('cursor', cursor)
    }
    return items
  }

  const wavePath = (id: string) => `${wavesPath}/${encodeURIComponent(id)}`

  return {
    list(
      closed: boolean,
      signal?: AbortSignal,
    ): Promise<readonly MigrationWaveSummary[]> {
      const query = new URLSearchParams(closed ? { closed: 'true' } : {})
      return every(wavesPath, query, 'waves', parseSummary, signal)
    },
    async read(id: string, signal?: AbortSignal): Promise<MigrationWaveDetail> {
      return parseDetail((await send(wavePath(id), { signal })).wave)
    },
    devices(
      id: string,
      filter: DeviceFilter = {},
      signal?: AbortSignal,
    ): Promise<readonly MigrationWaveDevice[]> {
      const query = new URLSearchParams()
      if (filter.state !== undefined) query.set('state', filter.state)
      if (filter.reason !== undefined) query.set('reason', filter.reason)
      const path = `${wavePath(id)}/devices`
      return every(path, query, 'devices', parseDevice, signal)
    },
    /** One page: an organisation's list has no bound worth reading whole. */
    async appleDevices(
      search: string,
      cursor: string | null,
      signal?: AbortSignal,
    ): Promise<AppleBusinessDevicePage> {
      const query = new URLSearchParams()
      if (search !== '') query.set('search', search)
      if (cursor !== null) query.set('cursor', cursor)
      const path = `${wavesPath}/apple-business-devices`
      const page = await send(query.size === 0 ? path : `${path}?${query}`, {
        signal,
      })
      return {
        observedAt: nullable(page.observedAt, time),
        devices: list(page.devices, parseAppleDevice),
        nextCursor: nullable(page.nextCursor, text),
      }
    },
    async create(details: WaveDetails): Promise<MigrationWave> {
      const body = JSON.stringify(details)
      return parseWave((await send(wavesPath, { method: 'POST', body })).wave)
    },
    /** The revision is the one last read, so a newer change is not lost. */
    async update(
      id: string,
      expectedRevision: number,
      details: WaveDetails,
    ): Promise<MigrationWave> {
      const body = JSON.stringify({ ...details, expectedRevision })
      return parseWave((await send(wavePath(id), { method: 'PUT', body })).wave)
    },
    async close(id: string): Promise<MigrationWave> {
      const path = `${wavePath(id)}/close`
      return parseWave((await send(path, { method: 'POST', body: '{}' })).wave)
    },
    /** One serial number a line, with an optional comma and note. */
    async addDevices(
      id: string,
      lines: string,
      skipInvalid: boolean,
    ): Promise<AddDevicesResult> {
      const path = `${wavePath(id)}/devices${skipInvalid ? '?skipInvalid=true' : ''}`
      return parseAddResult(
        await send(path, { method: 'POST', body: lines, type: 'text/csv' }),
      )
    },
    /** One request to Apple, for as many devices as one request takes. */
    async submitActivity(
      id: string,
      request: WaveActivityRequest,
    ): Promise<WaveActivityResult> {
      const path = `${wavePath(id)}/apple-business-activities`
      const body = JSON.stringify(request)
      return parseActivityResult(await send(path, { method: 'POST', body }))
    },
    async removeDevices(
      id: string,
      serialNumbers: readonly string[],
    ): Promise<void> {
      const path = `${wavePath(id)}/devices/remove`
      const body = JSON.stringify({ serialNumbers })
      list((await send(path, { method: 'POST', body })).removed, text)
    },
  }
}

export type MigrationWavesAPI = ReturnType<typeof createMigrationWavesApi>
