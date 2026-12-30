import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { record as isRecord } from '../../lib/wire-json'
import {
  parseOwnership,
  type CodeOwnership,
} from '../code-ownership/ownership-model.ts'

export type RuntimeSettingKind = 'boolean' | 'integer' | 'text' | 'text-list'
export type RuntimeSettingValue = boolean | number | string | readonly string[]

export interface RuntimeSetting {
  readonly key: string
  readonly group: string
  readonly groupLabel: string
  readonly label: string
  readonly description: string
  readonly effect: string | null
  /** Who or what the value covers. */
  readonly scope?: string | null
  /** When a saved change takes effect. */
  readonly applies?: string | null
  readonly kind: RuntimeSettingKind
  readonly unit: 'seconds' | null
  readonly minimum: number | null
  readonly maximum: number | null
  readonly maxItems: number | null
  readonly maxLength: number | null
  /** The key of the setting this one's value may not exceed. */
  readonly atMostSetting?: string | null
  /** The key of the setting this one's value may not fall below. */
  readonly atLeastSetting?: string | null
  readonly strictOrder?: boolean
  readonly default: RuntimeSettingValue
  readonly value: RuntimeSettingValue
  readonly isDefault: boolean
  /**
   * True while nothing is saved or after a reset: a later release's new default
   * reaches the setting. False for an explicit choice, even one equal to today's
   * default. A server that does not send it is read as following the default
   * only when the value equals it.
   */
  readonly followsDefault?: boolean
  /**
   * True when an explicit value is saved but is not in force, because this
   * release does not accept it or it is out of order with another setting.
   */
  readonly savedValueIgnored?: boolean
  readonly revision: number
  readonly updatedAt: string | null
  readonly updatedBy: string | null
  /** Present once an apply from the configuration repository set this value. */
  readonly ownership?: CodeOwnership
  readonly ownershipResourceId?: string
}

/** unknown: what decides the state could not be read; never a deliberate off. */
export type FeatureState =
  'on' | 'off' | 'needs-setup' | 'unavailable' | 'unknown'

/** What a feature that needs setup is missing. */
export interface FeaturePrerequisite {
  /** Start-up configuration, another feature, or a command on the host. */
  readonly kind: 'start-up' | 'feature' | 'host'
  readonly feature: string | null
  /** Configuration keys to set at start-up, never their values. */
  readonly keys: readonly string[]
  /** The operator guide section about it. */
  readonly guide: string | null
}

export interface FeatureStatus {
  readonly id: string
  readonly name: string
  readonly state: FeatureState
  readonly detail: string
  readonly settingKey: string | null
  readonly issue: number | null
  readonly prerequisite?: FeaturePrerequisite | null
  /** The connector that supplies what the feature uses. */
  readonly connector?: string | null
}

export interface RuntimeSettingsView {
  readonly settings: readonly RuntimeSetting[]
  readonly features: readonly FeatureStatus[]
  /** By setting key, what elsewhere on the server stops a setting from working. */
  readonly notices?: Readonly<Record<string, string>>
  readonly writeAvailable: boolean
}

export const runtimeSettingsPath = '/api/v1/settings/runtime'
const outboundMailPath = '/api/v1/settings/outbound-mail'
const packageStoragePath = '/api/v1/settings/package-storage'

type MailTransport = 'cloudflare-api' | 'smtp'
export interface OutboundMailInput {
  transport: MailTransport
  fromAddress: string
  fromName: string
  accountId: string
  credential: string
}

export interface OutboundMailView extends Omit<
  OutboundMailInput,
  'credential' | 'transport'
> {
  transport: MailTransport | ''
  revision: number
  restartPending: boolean
  state: 'unconfigured' | 'not-tested' | 'usable' | 'failed'
}

export function createOutboundMailApi(
  send: typeof fetch = (...args) => fetch(...args),
  cookies = () => document.cookie,
) {
  async function request(
    method: 'GET' | 'PUT' | 'POST',
    path: string,
    body?: object,
    signal?: AbortSignal,
  ): Promise<OutboundMailView> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    const response = await send(path, {
      method,
      headers: {
        'X-CSRF-Token': csrf,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      credentials: 'same-origin',
      redirect: 'error',
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      ...(signal === undefined ? {} : { signal }),
    })
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    const raw: unknown = await response.json()
    if (raw === null || typeof raw !== 'object')
      throw ConsoleAPIError.invalidResponse()
    const {
      revision,
      restartPending,
      state,
      transport,
      fromAddress,
      fromName,
      accountId,
    } = raw as Record<string, unknown>
    if (
      typeof revision !== 'number' ||
      !Number.isSafeInteger(revision) ||
      revision < 0 ||
      typeof restartPending !== 'boolean' ||
      (state !== 'unconfigured' &&
        state !== 'not-tested' &&
        state !== 'usable' &&
        state !== 'failed') ||
      (transport !== '' &&
        transport !== 'cloudflare-api' &&
        transport !== 'smtp') ||
      typeof fromAddress !== 'string' ||
      typeof fromName !== 'string' ||
      typeof accountId !== 'string'
    ) {
      throw ConsoleAPIError.invalidResponse()
    }
    return {
      revision,
      restartPending,
      state,
      transport,
      fromAddress,
      fromName,
      accountId,
    }
  }
  return {
    read: (signal?: AbortSignal) =>
      request('GET', outboundMailPath, undefined, signal),
    save: (expectedRevision: number, connection: OutboundMailInput | null) =>
      request('PUT', outboundMailPath, { expectedRevision, connection }),
    test: (expectedRevision: number, recipient: string) =>
      request('POST', `${outboundMailPath}/test`, {
        expectedRevision,
        recipient,
      }),
  }
}

export interface PackageBucketInput {
  endpoint: string
  region: string
  bucket: string
  prefix: string
  accessKeyId: string
  secretAccessKey: string
}

export interface PackageStorageView extends Omit<
  PackageBucketInput,
  'secretAccessKey'
> {
  revision: number
  restartPending: boolean
  location: 'directory' | 'bucket'
}

export function createPackageStorageApi(
  send: typeof fetch = (...args) => fetch(...args),
  cookies = () => document.cookie,
) {
  async function request(
    init: RequestInit,
    headers: Record<string, string> = {},
  ): Promise<PackageStorageView> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    const response = await send(packageStoragePath, {
      ...init,
      headers: { 'X-CSRF-Token': csrf, ...headers },
      credentials: 'same-origin',
      redirect: 'error',
    })
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    const raw: unknown = await response.json()
    if (raw === null || typeof raw !== 'object')
      throw ConsoleAPIError.invalidResponse()
    const {
      revision,
      restartPending,
      location,
      endpoint,
      region,
      bucket,
      prefix,
      accessKeyId,
    } = raw as Record<string, unknown>
    if (
      typeof revision !== 'number' ||
      !Number.isSafeInteger(revision) ||
      revision < 0 ||
      typeof restartPending !== 'boolean' ||
      (location !== 'directory' && location !== 'bucket') ||
      typeof endpoint !== 'string' ||
      typeof region !== 'string' ||
      typeof bucket !== 'string' ||
      typeof prefix !== 'string' ||
      typeof accessKeyId !== 'string'
    ) {
      throw ConsoleAPIError.invalidResponse()
    }
    return {
      revision,
      restartPending,
      location,
      endpoint,
      region,
      bucket,
      prefix,
      accessKeyId,
    }
  }
  return {
    read: (signal?: AbortSignal) =>
      request({ method: 'GET', ...(signal === undefined ? {} : { signal }) }),
    save: (expectedRevision: number, connection: PackageBucketInput | null) =>
      request(
        {
          method: 'PUT',
          body: JSON.stringify({ expectedRevision, connection }),
        },
        { 'Content-Type': 'application/json' },
      ),
  }
}

/** Says what stopped a save, without repeating anything that was entered. */
export function packageStorageSaveMessage(error: unknown): string {
  const status =
    error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
      ? error.cause.status
      : null
  if (status === 422)
    return 'The bucket did not pass its test, so nothing was saved. Check the address, region, bucket name and keys, and that the key may read, write, delete and list objects.'
  if (status === 409)
    return 'Someone else changed this setting. Refresh it before you try again.'
  if (status === 400)
    return 'Check the values. The address must start with https:// and have no path.'
  return 'The request could not be completed. Check your access, or refresh the setting before you try again.'
}

export function runtimeSettingPath(key: string): string {
  return `${runtimeSettingsPath}/${encodeURIComponent(key)}`
}

export interface RuntimeSettingUpdateRequest {
  readonly path: string
  readonly init: RequestInit
}

/**
 * The PUT for one setting. The server compares expectedRevision with the
 * stored revision and refuses a stale write, so no Idempotency-Key is sent
 * (the route refuses one).
 */
export function runtimeSettingUpdateRequest(
  key: string,
  value: RuntimeSettingValue,
  expectedRevision: number,
  csrf: string,
): RuntimeSettingUpdateRequest {
  return {
    path: runtimeSettingPath(key),
    init: {
      method: 'PUT',
      headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
      body: JSON.stringify({ value, expectedRevision }),
      credentials: 'same-origin',
      redirect: 'error',
    },
  }
}

/** The PUT that returns one setting to following the product default. */
export function runtimeSettingResetRequest(
  key: string,
  expectedRevision: number,
  csrf: string,
): RuntimeSettingUpdateRequest {
  return {
    path: runtimeSettingPath(key),
    init: {
      method: 'PUT',
      headers: { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
      body: JSON.stringify({ reset: true, expectedRevision }),
      credentials: 'same-origin',
      redirect: 'error',
    },
  }
}

/** One audited change to a setting. Needs audit.read. */
export interface RuntimeSettingHistoryEntry {
  readonly at: string
  readonly actorUserId: string
  readonly revision: number
  readonly before: RuntimeSettingValue
  /** The value saved; the product default for a reset. */
  readonly after: RuntimeSettingValue
  readonly beforeFollowsDefault: boolean
  /** True for a reset. */
  readonly afterFollowsDefault: boolean
}

export interface RuntimeSettingHistory {
  readonly entries: readonly RuntimeSettingHistoryEntry[]
  /** True when the setting has older changes that are not listed. */
  readonly truncated: boolean
}

export function runtimeSettingHistoryPath(key: string): string {
  return `${runtimeSettingPath(key)}/history`
}

export function parseRuntimeSettingHistory(
  value: unknown,
  kind: RuntimeSettingKind,
): RuntimeSettingHistory {
  if (
    !isRecord(value) ||
    !Array.isArray(value.entries) ||
    typeof value.truncated !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  const entries = value.entries.map((entry: unknown) => {
    if (
      !isRecord(entry) ||
      typeof entry.at !== 'string' ||
      typeof entry.actorUserId !== 'string' ||
      typeof entry.revision !== 'number' ||
      !Number.isInteger(entry.revision) ||
      entry.revision < 1 ||
      !validValue(kind, entry.before) ||
      !validValue(kind, entry.after) ||
      typeof entry.beforeFollowsDefault !== 'boolean' ||
      typeof entry.afterFollowsDefault !== 'boolean'
    )
      throw ConsoleAPIError.invalidResponse()
    return entry as unknown as RuntimeSettingHistoryEntry
  })
  return { entries, truncated: value.truncated }
}

export function createRuntimeSettingsApi(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
) {
  const request = options.fetch ?? ((input, init) => fetch(input, init))
  const cookies = options.cookies ?? (() => document.cookie)
  const csrfToken = () => {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    return csrf
  }
  const send = async (path: string, init: RequestInit): Promise<unknown> => {
    let response: Response
    try {
      response = await request(path, init)
    } catch (error) {
      throw (
        ConsoleAPIError.fromTransportFailure(error) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (response.status !== 200)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return (await response.json()) as unknown
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  return {
    async read(signal?: AbortSignal): Promise<RuntimeSettingsView> {
      return parseRuntimeSettingsView(
        await send(runtimeSettingsPath, {
          method: 'GET',
          headers: { 'X-CSRF-Token': csrfToken() },
          credentials: 'same-origin',
          redirect: 'error',
          ...(signal === undefined ? {} : { signal }),
        }),
      )
    },
    async update(
      key: string,
      value: RuntimeSettingValue,
      expectedRevision: number,
    ): Promise<RuntimeSetting> {
      const { path, init } = runtimeSettingUpdateRequest(
        key,
        value,
        expectedRevision,
        csrfToken(),
      )
      const body = await send(path, init)
      if (!isRecord(body)) throw ConsoleAPIError.invalidResponse()
      return parseRuntimeSetting(body.setting)
    },
    async reset(
      key: string,
      expectedRevision: number,
    ): Promise<RuntimeSetting> {
      const { path, init } = runtimeSettingResetRequest(
        key,
        expectedRevision,
        csrfToken(),
      )
      const body = await send(path, init)
      if (!isRecord(body)) throw ConsoleAPIError.invalidResponse()
      return parseRuntimeSetting(body.setting)
    },
    async history(
      key: string,
      kind: RuntimeSettingKind,
      signal?: AbortSignal,
    ): Promise<RuntimeSettingHistory> {
      return parseRuntimeSettingHistory(
        await send(runtimeSettingHistoryPath(key), {
          method: 'GET',
          headers: { 'X-CSRF-Token': csrfToken() },
          credentials: 'same-origin',
          redirect: 'error',
          ...(signal === undefined ? {} : { signal }),
        }),
        kind,
      )
    },
  }
}

export type RuntimeSettingsApi = ReturnType<typeof createRuntimeSettingsApi>

/** What the console says for a refused save, by the server's error code. */
export function runtimeSettingSaveMessage(
  error: unknown,
  setting?: Pick<RuntimeSetting, 'minimum' | 'maximum' | 'unit'>,
): {
  readonly message: string
  readonly reload: boolean
  /** The server refused a stale revision: keep the draft and show both values. */
  readonly conflict: boolean
} {
  const cause = error instanceof ConsoleAPIError ? error.cause : null
  const code =
    cause !== null && cause.kind === 'http-status' ? cause.code : null
  const status =
    cause !== null && cause.kind === 'http-status' ? cause.status : null
  if (status === 409 || code === 'invalid-state')
    return {
      message:
        'Someone else changed this setting since you opened the page. The latest value is shown with your attempted value; your edits are kept and nothing was overwritten.',
      reload: true,
      conflict: true,
    }
  if (code === 'invalid-value') {
    const bounds =
      setting !== undefined &&
      setting.minimum !== null &&
      setting.maximum !== null
        ? ` It must be from ${formatSettingNumber(setting.minimum, setting.unit)} to ${formatSettingNumber(setting.maximum, setting.unit)}.`
        : ''
    return {
      message: `That value is not accepted.${bounds}`,
      reload: false,
      conflict: false,
    }
  }
  // The page checks the order before it sends, so the other setting has changed
  // since it was read.
  if (code === 'invalid-combination')
    return {
      message:
        'That value conflicts with a related setting that changed since you opened the page. The settings have been reloaded; check both values and save again.',
      reload: true,
      conflict: false,
    }
  if (status === 403)
    return {
      message: 'This account cannot change runtime settings.',
      reload: false,
      conflict: false,
    }
  if (status === 404)
    return {
      message:
        'This server no longer has that setting. The settings have been reloaded.',
      reload: true,
      conflict: false,
    }
  return {
    message:
      'The setting was not saved. Nothing on the server was changed; try again.',
    reload: false,
    conflict: false,
  }
}

export function formatSettingNumber(
  value: number,
  unit: 'seconds' | null,
): string {
  return unit === 'seconds' ? humanSeconds(value) : String(value)
}

/** Whole seconds in the largest unit that divides them exactly. */
export function humanSeconds(seconds: number): string {
  if (!Number.isInteger(seconds) || seconds < 0) return `${seconds} seconds`
  const units: readonly (readonly [string, number])[] = [
    ['day', 86400],
    ['hour', 3600],
    ['minute', 60],
    ['second', 1],
  ]
  for (const [name, size] of units) {
    if (seconds >= size && seconds % size === 0) {
      const count = seconds / size
      return `${count} ${name}${count === 1 ? '' : 's'}`
    }
  }
  return '0 seconds'
}

function nullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}

function optionalKey(value: unknown): value is string | null | undefined {
  return value === undefined || nullableString(value)
}

function optionalPrerequisite(value: unknown): boolean {
  return (
    value === undefined ||
    value === null ||
    (isRecord(value) &&
      (value.kind === 'start-up' ||
        value.kind === 'feature' ||
        value.kind === 'host') &&
      nullableString(value.feature) &&
      Array.isArray(value.keys) &&
      value.keys.every((key) => typeof key === 'string') &&
      nullableString(value.guide))
  )
}

function nullableCount(value: unknown): value is number | null {
  return (
    value === null || (typeof value === 'number' && Number.isInteger(value))
  )
}

function validValue(kind: RuntimeSettingKind, value: unknown): boolean {
  switch (kind) {
    case 'boolean':
      return typeof value === 'boolean'
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value)
    case 'text':
      return typeof value === 'string'
    case 'text-list':
      return (
        Array.isArray(value) && value.every((item) => typeof item === 'string')
      )
  }
}

const kinds: readonly RuntimeSettingKind[] = [
  'boolean',
  'integer',
  'text',
  'text-list',
]
const states: readonly FeatureState[] = [
  'on',
  'off',
  'needs-setup',
  'unavailable',
  'unknown',
]

export function parseRuntimeSetting(value: unknown): RuntimeSetting {
  if (
    !isRecord(value) ||
    typeof value.key !== 'string' ||
    typeof value.group !== 'string' ||
    typeof value.groupLabel !== 'string' ||
    typeof value.label !== 'string' ||
    typeof value.description !== 'string' ||
    !nullableString(value.effect) ||
    !optionalKey(value.scope) ||
    !optionalKey(value.applies) ||
    !kinds.includes(value.kind as RuntimeSettingKind) ||
    (value.unit !== null && value.unit !== 'seconds') ||
    !nullableCount(value.minimum) ||
    !nullableCount(value.maximum) ||
    !nullableCount(value.maxItems) ||
    !nullableCount(value.maxLength) ||
    !optionalKey(value.atMostSetting) ||
    !optionalKey(value.atLeastSetting) ||
    (value.strictOrder !== undefined &&
      typeof value.strictOrder !== 'boolean') ||
    !validValue(value.kind as RuntimeSettingKind, value.default) ||
    !validValue(value.kind as RuntimeSettingKind, value.value) ||
    typeof value.isDefault !== 'boolean' ||
    (value.followsDefault !== undefined &&
      typeof value.followsDefault !== 'boolean') ||
    (value.savedValueIgnored !== undefined &&
      typeof value.savedValueIgnored !== 'boolean') ||
    typeof value.revision !== 'number' ||
    !Number.isInteger(value.revision) ||
    value.revision < 0 ||
    !nullableString(value.updatedAt) ||
    !nullableString(value.updatedBy) ||
    (value.ownershipResourceId !== undefined &&
      typeof value.ownershipResourceId !== 'string')
  )
    throw ConsoleAPIError.invalidResponse()
  if (value.ownership !== undefined) parseOwnership(value.ownership)
  return value as unknown as RuntimeSetting
}

export function parseFeatureStatus(value: unknown): FeatureStatus {
  if (
    !isRecord(value) ||
    typeof value.id !== 'string' ||
    typeof value.name !== 'string' ||
    !states.includes(value.state as FeatureState) ||
    typeof value.detail !== 'string' ||
    !nullableString(value.settingKey) ||
    !nullableCount(value.issue) ||
    !optionalPrerequisite(value.prerequisite) ||
    !optionalKey(value.connector)
  )
    throw ConsoleAPIError.invalidResponse()
  return value as unknown as FeatureStatus
}

function isNotices(value: unknown): value is Record<string, string> {
  return (
    isRecord(value) &&
    Object.values(value).every((notice) => typeof notice === 'string')
  )
}

export function parseRuntimeSettingsView(value: unknown): RuntimeSettingsView {
  if (
    !isRecord(value) ||
    !Array.isArray(value.settings) ||
    !Array.isArray(value.features) ||
    (value.notices !== undefined && !isNotices(value.notices)) ||
    typeof value.writeAvailable !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    settings: value.settings.map(parseRuntimeSetting),
    features: value.features.map(parseFeatureStatus),
    ...(value.notices === undefined ? {} : { notices: value.notices }),
    writeAvailable: value.writeAvailable,
  }
}
