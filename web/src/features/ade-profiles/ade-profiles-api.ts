import {
  parseOwnership,
  type CodeOwnership,
} from '../code-ownership/ownership-model.ts'
import { ConsoleAPIError } from '../../lib/console-api-error.ts'

// Strict client for the Automated Device Enrolment profile routes. A change is
// recorded by a request and carried out by the server afterwards, so a reply to
// a request is never a result: the result is the change's own record.
export const adePlatforms = ['macos', 'ios', 'ipados'] as const
export type ADEProfilePlatform = (typeof adePlatforms)[number]
export const adeOutcomes = [
  'pending',
  'completed',
  'partial',
  'refused',
  'unknown',
] as const
export type ADEOutcome = (typeof adeOutcomes)[number]
export const adeCauses = [
  'authority-lost',
  'account-changed',
  'credential',
  'terms-not-signed',
  'sync-failed',
  'invalid',
  'device-unavailable',
  'rejected',
  'no-device-accepted',
  'upstream',
  'invalid-response',
  'cancelled',
  'storage',
  'interrupted',
] as const
export type ADECause = (typeof adeCauses)[number]
export const adeResults = [
  'assigned',
  'throttled',
  'not-accessible',
  'failed',
  'unanswered',
  'not-sent',
] as const
export type ADEResult = (typeof adeResults)[number]

export type ADEProfileDefinition = {
  platform: ADEProfilePlatform
  osMajor: number
  osMinor: number
  profileName: string
  isSupervised: boolean
  isMandatory: boolean
  isMdmRemovable: boolean
  awaitDeviceConfigured: boolean
  requireSignIn?: boolean
  prefillPrimaryAccount?: boolean
  lockPrimaryAccount?: boolean
  autoAdvanceSetup?: boolean
  language?: string | null
  region?: string | null
  skipSetupItems: string[]
  department: string | null
}
export type ADEProfile = ADEProfileDefinition & {
  id: string
  profileUuid: string
  definedHere: boolean
  isDefault?: boolean
  /** Who owns the default of this profile's platform, once Git has set it. */
  defaultOwnership?: CodeOwnership
  defaultOwnershipResourceId?: string
  retired?: boolean
  supportEmailAddress: string | null
  supportPhoneNumber: string | null
  observedDevices: number
}
/** A contact left undefined takes the organisation's; null means none. */
export type ADEProfileInput = ADEProfileDefinition & {
  supportEmailAddress?: string | null
  supportPhoneNumber?: string | null
}
export type ADEUnmatchedProfile = {
  profileUuid: string
  observedDevices: number
}
export type ADEChange = {
  id: string
  kind: 'define' | 'assign'
  automatic?: boolean
  profileUuid: string | null
  profileName: string | null
  outcome: ADEOutcome
  started: boolean
  cause: ADECause | null
  deviceCount: number
  assignedCount: number | null
  readback: { current: number; notCurrent: number } | null
  requestedAt: string
  resolvedAt: string | null
}
export type ADEChangeDevice = {
  id: string
  serial: string
  result: ADEResult | null
  observedProfileUuid: string | null
  observedProfileStatus: 'empty' | 'assigned' | 'pushed' | 'removed' | null
  unansweredRequest: boolean
}
export type ADEChangeDetail = ADEChange & { devices: ADEChangeDevice[] }
export type ADEProfilePage = {
  status: 'observed' | 'no-token'
  asOf: string
  devicesPerAssignment: number
  defaultEligibleDevices?: Record<ADEProfilePlatform, number>
  profiles: ADEProfile[]
  nextCursor: string | null
  unmatched: ADEUnmatchedProfile[]
  changes: ADEChange[]
}
export type ADESetupItem = { key: string; label: string; description: string }
export type ADEProfileOptions = {
  platform: ADEProfilePlatform
  osMajor: number
  osMinor: number
  setupItems: ADESetupItem[]
  offersAutoAdvance?: boolean
}
export type ADERelease = Pick<ADEProfileOptions, 'osMajor' | 'osMinor'>

const profilesPath = '/api/v1/mdm/ade-profiles'

/** The root supplies the owner client's transports: no fetch or auth here. */
export function createADEProfilesAPI(
  read: (path: string) => Promise<unknown>,
  submit: (
    path: string,
    body: unknown,
    expectedStatus: 200 | 202,
  ) => Promise<unknown>,
  retire: (path: string) => Promise<void>,
) {
  return {
    async list(cursor?: string): Promise<ADEProfilePage> {
      return parseADEProfilePage(
        await read(
          profilesPath +
            (cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''),
        ),
      )
    },
    async releases(platform: ADEProfilePlatform): Promise<ADERelease[]> {
      const reply = exact(
        await read(`/api/v1/mdm/ade-profile-options/${platform}`),
        ['platform', 'releases'],
      )
      if (reply.platform !== platform) fail()
      const releases = unique(
        array(reply.releases, (value) => {
          const r = exact(value, ['osMajor', 'osMinor'])
          return { osMajor: count(r.osMajor), osMinor: count(r.osMinor) }
        }),
        ({ osMajor, osMinor }) => `${osMajor}.${osMinor}`,
      )
      if (releases.length === 0) fail()
      return releases
    },
    retire: (id: string) =>
      retire(`${profilesPath}/${encodeURIComponent(id)}/retirement`),
    async options(
      platform: ADEProfilePlatform,
      major: number,
      minor: number,
    ): Promise<ADEProfileOptions> {
      const options = parseADEProfileOptions(
        await read(
          `/api/v1/mdm/ade-profile-options/${platform}/${major}.${minor}`,
        ),
      )
      if (
        options.platform !== platform ||
        options.osMajor !== major ||
        options.osMinor !== minor
      )
        fail()
      return options
    },
    async change(id: string): Promise<ADEChangeDetail> {
      const detail = parseADEChangeDetail(
        await read(`/api/v1/mdm/ade-profile-changes/${id}`),
      )
      if (detail.id !== id) fail()
      return detail
    },
    /** changeId is the caller's: the same submission again is the same change. */
    async define(changeId: string, input: ADEProfileInput): Promise<ADEChange> {
      return sameChange(
        changeId,
        await submit(profilesPath, { changeId, ...input }, 202),
      )
    },
    async reviewBackup(changeId: string, resource: string) {
      const reply = exact(
        await submit(
          `${profilesPath}/restore/${changeId}`,
          { mode: 'plan', resource },
          200,
        ),
        [
          'name',
          'platform',
          'osMajor',
          'osMinor',
          'assignmentCount',
          'planDigest',
          'status',
        ],
      )
      const planDigest = str(reply.planDigest)
      if (!/^[a-f0-9]{64}$/u.test(planDigest)) fail()
      return {
        name: text(reply.name),
        platform: one(reply.platform, adePlatforms),
        osMajor: count(reply.osMajor),
        osMinor: count(reply.osMinor),
        assignmentCount: count(reply.assignmentCount),
        planDigest,
        status: one(reply.status, [
          'definition-ready',
          'assignment-restore-blocked',
          'retired',
          'retirement-unknown',
        ] as const),
      }
    },
    async restoreDefinition(
      changeId: string,
      resource: string,
      expectedPlanDigest: string,
    ): Promise<ADEChange> {
      return sameChange(
        changeId,
        await submit(
          `${profilesPath}/restore/${changeId}`,
          {
            mode: 'definitions-only',
            resource,
            expectedPlanDigest,
          },
          202,
        ),
      )
    },
    async setDefault(platform: ADEProfilePlatform, profileId: string | null) {
      const response = exact(
        await submit(
          `/api/v1/mdm/ade-profile-defaults/${platform}`,
          { profileId },
          200,
        ),
        ['profileId'],
      )
      if (nullable(response.profileId, selector) !== profileId) fail()
    },
    async assign(
      changeId: string,
      profileId: string,
      deviceIds: readonly string[],
    ): Promise<ADEChange> {
      return sameChange(
        changeId,
        await submit(
          `${profilesPath}/${encodeURIComponent(profileId)}/assignments`,
          { changeId, deviceIds: [...deviceIds] },
          202,
        ),
      )
    },
  }
}
export type ADEProfilesAPI = ReturnType<typeof createADEProfilesAPI>

function sameChange(id: string, value: unknown): ADEChange {
  const change = parseADEChange(value)
  if (change.id !== id) fail()
  return change
}

function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
function exact(
  value: unknown,
  keys: string[],
  optional: string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return fail()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).some(
      (key) => !keys.includes(key) && !optional.includes(key),
    ) ||
    keys.some((key) => !Object.hasOwn(record, key))
  )
    fail()
  return record
}
function str(value: unknown): string {
  if (typeof value !== 'string') return fail()
  return value
}
function text(value: unknown): string {
  const s = str(value)
  if (s === '') fail()
  return s
}
function bool(value: unknown): boolean {
  if (typeof value !== 'boolean') return fail()
  return value
}
function count(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0)
    return fail()
  return value
}
function one<T extends string>(value: unknown, choices: readonly T[]): T {
  if (!choices.includes(value as T)) return fail()
  return value as T
}
function nullable<T>(value: unknown, parse: (v: unknown) => T): T | null {
  return value === null ? null : parse(value)
}
function array<T>(value: unknown, parse: (v: unknown) => T): T[] {
  if (!Array.isArray(value)) return fail()
  return value.map(parse)
}
function time(value: unknown): string {
  const s = str(value)
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/u.test(s) ||
    !Number.isFinite(Date.parse(s))
  )
    fail()
  return s
}
function uuid(value: unknown): string {
  const s = str(value)
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(s)
  )
    fail()
  return s
}
function selector(value: unknown): string {
  const s = str(value)
  if (!/^[A-Za-z0-9_-]+$/u.test(s)) fail()
  return s
}
function unique<T>(values: T[], key: (value: T) => string): T[] {
  if (new Set(values.map(key)).size !== values.length) fail()
  return values
}

function profile(value: unknown): ADEProfile {
  const r = exact(
    value,
    [
      'id',
      'profileUuid',
      'platform',
      'osMajor',
      'osMinor',
      'definedHere',
      'profileName',
      'isSupervised',
      'isMandatory',
      'isMdmRemovable',
      'awaitDeviceConfigured',
      'skipSetupItems',
      'department',
      'supportEmailAddress',
      'supportPhoneNumber',
      'observedDevices',
    ],
    [
      'isDefault',
      'defaultOwnership',
      'defaultOwnershipResourceId',
      'retired',
      'requireSignIn',
      'prefillPrimaryAccount',
      'lockPrimaryAccount',
      'autoAdvanceSetup',
      'language',
      'region',
    ],
  )
  return {
    id: selector(r.id),
    profileUuid: text(r.profileUuid),
    platform: one(r.platform, adePlatforms),
    osMajor: count(r.osMajor),
    osMinor: count(r.osMinor),
    definedHere: bool(r.definedHere),
    ...(Object.hasOwn(r, 'isDefault') ? { isDefault: bool(r.isDefault) } : {}),
    ...(Object.hasOwn(r, 'defaultOwnership')
      ? {
          defaultOwnership: parseOwnership(r.defaultOwnership) ?? undefined,
          defaultOwnershipResourceId: text(r.defaultOwnershipResourceId),
        }
      : {}),
    profileName: str(r.profileName),
    isSupervised: bool(r.isSupervised),
    isMandatory: bool(r.isMandatory),
    isMdmRemovable: bool(r.isMdmRemovable),
    awaitDeviceConfigured: bool(r.awaitDeviceConfigured),
    ...(Object.hasOwn(r, 'requireSignIn')
      ? { requireSignIn: bool(r.requireSignIn) }
      : {}),
    ...(Object.hasOwn(r, 'prefillPrimaryAccount')
      ? { prefillPrimaryAccount: bool(r.prefillPrimaryAccount) }
      : {}),
    ...(Object.hasOwn(r, 'lockPrimaryAccount')
      ? { lockPrimaryAccount: bool(r.lockPrimaryAccount) }
      : {}),
    skipSetupItems: array(r.skipSetupItems, text),
    department: nullable(r.department, str),
    supportEmailAddress: nullable(r.supportEmailAddress, str),
    supportPhoneNumber: nullable(r.supportPhoneNumber, str),
    observedDevices: count(r.observedDevices),
    ...(Object.hasOwn(r, 'retired') ? { retired: bool(r.retired) } : {}),
    ...(Object.hasOwn(r, 'autoAdvanceSetup')
      ? { autoAdvanceSetup: bool(r.autoAdvanceSetup) }
      : {}),
    ...(Object.hasOwn(r, 'language')
      ? { language: nullable(r.language, str) }
      : {}),
    ...(Object.hasOwn(r, 'region') ? { region: nullable(r.region, str) } : {}),
  }
}

const changeKeys = [
  'id',
  'kind',
  'profileUuid',
  'profileName',
  'outcome',
  'started',
  'cause',
  'deviceCount',
  'assignedCount',
  'readback',
  'requestedAt',
  'resolvedAt',
]
// A reply that calls a change completed while devices are missing, or that has
// no cause for a refusal, is refused rather than shown.
function change(r: Record<string, unknown>): ADEChange {
  const out: ADEChange = {
    id: uuid(r.id),
    kind: one(r.kind, ['define', 'assign'] as const),
    ...(Object.hasOwn(r, 'automatic') ? { automatic: bool(r.automatic) } : {}),
    profileUuid: nullable(r.profileUuid, text),
    profileName: nullable(r.profileName, str),
    outcome: one(r.outcome, adeOutcomes),
    started: bool(r.started),
    cause: nullable(r.cause, (v) => one(v, adeCauses)),
    deviceCount: count(r.deviceCount),
    assignedCount: nullable(r.assignedCount, count),
    readback: nullable(r.readback, (v) => {
      const b = exact(v, ['current', 'notCurrent'])
      return { current: count(b.current), notCurrent: count(b.notCurrent) }
    }),
    requestedAt: time(r.requestedAt),
    resolvedAt: nullable(r.resolvedAt, time),
  }
  const pending = out.outcome === 'pending'
  if (
    pending !== (out.resolvedAt === null) ||
    pending !== (out.assignedCount === null) ||
    (out.kind === 'define') !== (out.deviceCount === 0) ||
    (out.outcome === 'completed' && out.assignedCount !== out.deviceCount) ||
    (out.outcome === 'partial' &&
      (out.assignedCount === 0 || out.assignedCount === out.deviceCount)) ||
    ((out.outcome === 'refused' || out.outcome === 'unknown') &&
      out.cause === null) ||
    ((pending || out.outcome === 'completed') && out.cause !== null)
  )
    fail()
  return out
}
export function parseADEChange(value: unknown): ADEChange {
  return change(exact(value, changeKeys, ['automatic']))
}
export function parseADEChangeDetail(value: unknown): ADEChangeDetail {
  const r = exact(value, [...changeKeys, 'devices'], ['automatic'])
  const base = change(r)
  const devices = unique(
    array(r.devices, (v): ADEChangeDevice => {
      const d = exact(v, [
        'id',
        'serial',
        'result',
        'observedProfileUuid',
        'observedProfileStatus',
        'unansweredRequest',
      ])
      return {
        id: selector(d.id),
        serial: text(d.serial),
        result: nullable(d.result, (x) => one(x, adeResults)),
        observedProfileUuid: nullable(d.observedProfileUuid, text),
        observedProfileStatus: nullable(d.observedProfileStatus, (x) =>
          one(x, ['empty', 'assigned', 'pushed', 'removed'] as const),
        ),
        unansweredRequest: bool(d.unansweredRequest),
      }
    }),
    ({ id }) => id,
  )
  if (
    devices.length !== base.deviceCount ||
    (base.assignedCount !== null &&
      devices.filter(({ result }) => result === 'assigned').length !==
        base.assignedCount)
  )
    fail()
  return { ...base, devices }
}
export function parseADEProfilePage(value: unknown): ADEProfilePage {
  const r = exact(
    value,
    [
      'status',
      'asOf',
      'devicesPerAssignment',
      'profiles',
      'nextCursor',
      'unmatched',
      'changes',
    ],
    ['defaultEligibleDevices'],
  )
  const page: ADEProfilePage = {
    status: one(r.status, ['observed', 'no-token'] as const),
    asOf: time(r.asOf),
    devicesPerAssignment: count(r.devicesPerAssignment),
    profiles: unique(array(r.profiles, profile), ({ id }) => id),
    nextCursor: nullable(r.nextCursor, selector),
    unmatched: unique(
      array(r.unmatched, (v) => {
        const u = exact(v, ['profileUuid', 'observedDevices'])
        return {
          profileUuid: text(u.profileUuid),
          observedDevices: count(u.observedDevices),
        }
      }),
      ({ profileUuid }) => profileUuid,
    ),
    changes: unique(array(r.changes, parseADEChange), ({ id }) => id),
  }
  if (Object.hasOwn(r, 'defaultEligibleDevices')) {
    if (page.status !== 'observed') fail()
    const eligible = exact(r.defaultEligibleDevices, [...adePlatforms])
    page.defaultEligibleDevices = {
      macos: count(eligible.macos),
      ios: count(eligible.ios),
      ipados: count(eligible.ipados),
    }
  }
  if (
    (page.status === 'no-token' &&
      (page.profiles.length !== 0 ||
        page.changes.length !== 0 ||
        page.unmatched.length !== 0 ||
        page.nextCursor !== null)) ||
    (page.nextCursor !== null && page.profiles.at(-1)?.id !== page.nextCursor)
  )
    fail()
  return page
}
export function parseADEProfileOptions(value: unknown): ADEProfileOptions {
  const r = exact(
    value,
    ['platform', 'osMajor', 'osMinor', 'setupItems'],
    ['offersAutoAdvance'],
  )
  return {
    platform: one(r.platform, adePlatforms),
    osMajor: count(r.osMajor),
    osMinor: count(r.osMinor),
    ...(Object.hasOwn(r, 'offersAutoAdvance')
      ? { offersAutoAdvance: bool(r.offersAutoAdvance) }
      : {}),
    setupItems: unique(
      array(r.setupItems, (v) => {
        const i = exact(v, ['key', 'label', 'description'])
        return {
          key: text(i.key),
          label: text(i.label),
          description: text(i.description),
        }
      }),
      ({ key }) => key,
    ),
  }
}
