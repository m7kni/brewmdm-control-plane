import limits from '../../../../api/remediation-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type RemediationRing = 'canary' | 'early' | 'broad'
export interface RingSetting {
  readonly ring: RemediationRing
  readonly enabled: boolean
  readonly waveLimit: number
  readonly rateWindowSeconds: number
  readonly changedAt: string
  readonly revision: number
}
export interface GlobalControls {
  readonly enabled: boolean
  readonly minimumSeverity: 'high' | 'critical'
  readonly minimumConfidence: number
  readonly minimumDwellSeconds: number
  readonly maximumEvidenceAgeSeconds: number
  readonly remediateKnownExploited: boolean
  readonly manualHalted: boolean
  readonly expectedRevision: number
}
export interface RemediationSettings extends Omit<
  GlobalControls,
  'expectedRevision'
> {
  readonly globalEnabled: boolean
  readonly revision: number
  readonly failureHalted: boolean
  readonly items: readonly RingSetting[]
}

export type MaintenanceWindowKind = 'one-off' | 'weekly'
export type MaintenanceWindowTimeBasis = 'fixed' | 'device-local'

export interface MaintenanceWindowScope {
  readonly fleetWide: boolean
  readonly groupIds: readonly string[]
}

export interface MaintenanceWindow {
  readonly id: string
  readonly name: string
  readonly kind: MaintenanceWindowKind
  readonly timeBasis: MaintenanceWindowTimeBasis
  readonly fixedTimezone: string
  readonly fixedStart: string
  readonly fixedEnd: string
  readonly localStart: string
  readonly localEnd: string
  readonly weekdays: number
  readonly startMinute: number
  readonly endMinute: number
  readonly scope: MaintenanceWindowScope
  readonly enabled: boolean
  readonly createdAt: string
  readonly updatedAt: string
}

export interface MaintenanceWindowInput {
  readonly name: string
  readonly kind: MaintenanceWindowKind
  readonly timeBasis: MaintenanceWindowTimeBasis
  readonly fixedTimezone?: string
  readonly fixedStart?: string
  readonly fixedEnd?: string
  readonly localStart?: string
  readonly localEnd?: string
  readonly weekdays?: number
  readonly startMinute?: number
  readonly endMinute?: number
  readonly scope: MaintenanceWindowScope
}
function csrf(): string {
  const value = readCSRFCookie(document.cookie)
  if (!value) throw ConsoleAPIError.fromHTTPStatus(401)
  return value
}
async function request(
  path: string,
  init: RequestInit = {},
): Promise<Response> {
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
  headers.set('X-CSRF-Token', csrf())
  const response = await fetch(path, {
    credentials: 'same-origin',
    redirect: 'error',
    ...init,
    headers,
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return response
}
function record(
  value: unknown,
  fields: readonly string[],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const result = value as Record<string, unknown>
  if (
    Object.keys(result).length !== fields.length ||
    fields.some((field) => !(field in result))
  )
    throw ConsoleAPIError.invalidResponse()
  return result
}
function validRevision(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function parseRing(value: unknown): RingSetting {
  const v = record(value, [
    'ring',
    'enabled',
    'waveLimit',
    'rateWindowSeconds',
    'changedAt',
    'revision',
  ])
  if (
    (v.ring !== 'canary' && v.ring !== 'early' && v.ring !== 'broad') ||
    typeof v.enabled !== 'boolean' ||
    typeof v.waveLimit !== 'number' ||
    !Number.isInteger(v.waveLimit) ||
    v.waveLimit < limits.waveLimitMinimum ||
    v.waveLimit > limits.waveLimitMaximum ||
    typeof v.rateWindowSeconds !== 'number' ||
    !Number.isInteger(v.rateWindowSeconds) ||
    v.rateWindowSeconds < limits.durationMinimumSeconds ||
    v.rateWindowSeconds > limits.durationMaximumSeconds ||
    typeof v.changedAt !== 'string' ||
    !validRevision(v.revision)
  )
    throw ConsoleAPIError.invalidResponse()
  return v as unknown as RingSetting
}

function parseMaintenanceWindowScope(value: unknown): MaintenanceWindowScope {
  const v = record(value, ['fleetWide', 'groupIds'])
  if (
    typeof v.fleetWide !== 'boolean' ||
    !Array.isArray(v.groupIds) ||
    v.groupIds.some((id) => typeof id !== 'string')
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return { fleetWide: v.fleetWide, groupIds: v.groupIds as string[] }
}

function parseMaintenanceWindow(value: unknown): MaintenanceWindow {
  const v = record(value, [
    'id',
    'name',
    'kind',
    'timeBasis',
    'fixedTimezone',
    'fixedStart',
    'fixedEnd',
    'localStart',
    'localEnd',
    'weekdays',
    'startMinute',
    'endMinute',
    'scope',
    'enabled',
    'createdAt',
    'updatedAt',
  ])
  if (
    typeof v.id !== 'string' ||
    typeof v.name !== 'string' ||
    (v.kind !== 'one-off' && v.kind !== 'weekly') ||
    (v.timeBasis !== 'fixed' && v.timeBasis !== 'device-local') ||
    typeof v.fixedTimezone !== 'string' ||
    typeof v.fixedStart !== 'string' ||
    typeof v.fixedEnd !== 'string' ||
    typeof v.localStart !== 'string' ||
    typeof v.localEnd !== 'string' ||
    typeof v.weekdays !== 'number' ||
    !Number.isInteger(v.weekdays) ||
    typeof v.startMinute !== 'number' ||
    !Number.isInteger(v.startMinute) ||
    typeof v.endMinute !== 'number' ||
    !Number.isInteger(v.endMinute) ||
    typeof v.enabled !== 'boolean' ||
    typeof v.createdAt !== 'string' ||
    typeof v.updatedAt !== 'string'
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return {
    ...v,
    scope: parseMaintenanceWindowScope(v.scope),
  } as unknown as MaintenanceWindow
}

export async function getMaintenanceWindows(): Promise<
  readonly MaintenanceWindow[]
> {
  const v = record(
    await (await request('/api/v1/maintenance-windows')).json(),
    ['items'],
  )
  if (!Array.isArray(v.items)) throw ConsoleAPIError.invalidResponse()
  return v.items.map(parseMaintenanceWindow)
}

export async function createMaintenanceWindow(
  input: MaintenanceWindowInput,
): Promise<MaintenanceWindow> {
  const v = record(
    await (
      await request('/api/v1/maintenance-windows', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input),
      })
    ).json(),
    ['window'],
  )
  return parseMaintenanceWindow(v.window)
}

export async function setMaintenanceWindowEnabled(
  id: string,
  enabled: boolean,
): Promise<MaintenanceWindow> {
  const v = record(
    await (
      await request(`/api/v1/maintenance-windows/${id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled }),
      })
    ).json(),
    ['window'],
  )
  return parseMaintenanceWindow(v.window)
}

export async function deleteMaintenanceWindow(id: string): Promise<void> {
  await request(`/api/v1/maintenance-windows/${id}`, { method: 'DELETE' })
}

export async function overrideMaintenanceSchedule(
  scheduleId: string,
  reason: string,
): Promise<void> {
  await request(
    `/api/v1/operation-schedules/${scheduleId}/maintenance-override`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        confirmation: 'OVERRIDE MAINTENANCE WINDOW',
        reason,
      }),
    },
  )
}
export async function getRemediationSettings(
  options?: ConsoleReadOptions,
): Promise<
  RemediationSettings & {
    readonly promotedRings: readonly RemediationRing[]
    readonly excludedPackages: readonly string[]
    readonly excludedGroupIds: readonly string[]
  }
> {
  const response = await request('/api/v1/remediation', {
    headers: consolePollHeaders(options?.background),
  })
  const v = record(await response.json(), [
    'globalEnabled',
    'minimumSeverity',
    'minimumConfidence',
    'minimumDwellSeconds',
    'maximumEvidenceAgeSeconds',
    'remediateKnownExploited',
    'manualHalted',
    'failureHalted',
    'revision',
    'items',
    'promotedRings',
    'excludedPackages',
    'excludedGroupIds',
  ])
  if (
    typeof v.globalEnabled !== 'boolean' ||
    (v.minimumSeverity !== 'high' && v.minimumSeverity !== 'critical') ||
    typeof v.minimumConfidence !== 'number' ||
    typeof v.minimumDwellSeconds !== 'number' ||
    typeof v.maximumEvidenceAgeSeconds !== 'number' ||
    typeof v.remediateKnownExploited !== 'boolean' ||
    typeof v.manualHalted !== 'boolean' ||
    typeof v.failureHalted !== 'boolean' ||
    !validRevision(v.revision) ||
    !Array.isArray(v.items) ||
    !Array.isArray(v.promotedRings) ||
    !Array.isArray(v.excludedPackages) ||
    !Array.isArray(v.excludedGroupIds)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    globalEnabled: v.globalEnabled,
    enabled: v.globalEnabled,
    minimumSeverity: v.minimumSeverity,
    minimumConfidence: v.minimumConfidence,
    minimumDwellSeconds: v.minimumDwellSeconds,
    maximumEvidenceAgeSeconds: v.maximumEvidenceAgeSeconds,
    remediateKnownExploited: v.remediateKnownExploited,
    manualHalted: v.manualHalted,
    failureHalted: v.failureHalted,
    revision: v.revision,
    items: v.items.map(parseRing),
    promotedRings: v.promotedRings as RemediationRing[],
    excludedPackages: v.excludedPackages as string[],
    excludedGroupIds: v.excludedGroupIds as string[],
  }
}
export async function setGlobalRemediation(
  input: GlobalControls,
): Promise<void> {
  await request('/api/v1/remediation/global', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  })
}
export async function setRemediationRing(
  ring: RemediationRing,
  enabled: boolean,
  waveLimit: number,
  rateWindowSeconds: number,
  expectedRevision: number,
): Promise<void> {
  await request(`/api/v1/remediation/rings/${ring}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      enabled,
      waveLimit,
      rateWindowSeconds,
      expectedRevision,
    }),
  })
}
export async function setPromotion(
  ring: Exclude<RemediationRing, 'canary'>,
  enabled: boolean,
): Promise<void> {
  await request(`/api/v1/remediation/promotions/${ring}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled, reason: 'Owner-reviewed ring promotion' }),
  })
}
export async function setPackageExclusion(
  identity: string,
  excluded: boolean,
): Promise<void> {
  await request('/api/v1/remediation/package-exclusions', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ identity, excluded }),
  })
}
export async function setGroupExclusion(
  groupId: string,
  excluded: boolean,
): Promise<void> {
  await request('/api/v1/remediation/group-exclusions', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ groupId, excluded }),
  })
}
export async function clearFailureHalt(): Promise<void> {
  await request('/api/v1/remediation/failure-halt/clear', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  })
}
