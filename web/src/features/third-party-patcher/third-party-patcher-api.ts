import patcherLimits from '../../../../internal/mdm/thirdpartypatcher/thirdpartypatcher-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { record as isRecord } from '../../lib/wire-json'

export type PatcherValue = boolean | number | string
export type PatcherManager = 'patcher' | 'other'
export type PatcherInstall = 'update' | 'require' | 'offer'
export type PatcherOpenWork = 'preserve' | 'ask' | 'close'

export interface PatcherTitle {
  readonly label: string
  readonly managedBy: PatcherManager
  /** Empty for a title updated another way. */
  readonly install: PatcherInstall | ''
  readonly delayDays: number | null
}

export interface PatcherSettings {
  readonly preset: string
  readonly openWork: PatcherOpenWork
  readonly titles: readonly PatcherTitle[]
  readonly values: Readonly<Record<string, PatcherValue>>
  readonly notifierProfile: boolean
  readonly availableSoftwareAccess: boolean
}

export interface PatcherCondition {
  /** A control, or @offers: a title is offered in Available Software. */
  readonly key: string
  readonly value: PatcherValue
  readonly not: boolean
}

export interface PatcherControl {
  readonly key: string
  readonly group: string
  readonly label: string
  readonly help: string
  readonly kind: 'boolean' | 'integer' | 'choice' | 'text'
  readonly minimum: number | null
  readonly maximum: number | null
  readonly unit: string
  readonly choices: readonly {
    readonly value: PatcherValue
    readonly label: string
  }[]
  readonly format: string
  readonly preset: PatcherValue
  readonly when: readonly PatcherCondition[]
  readonly whenUnmet: string
}

export interface PatcherKey {
  readonly key: string
  readonly disposition: 'control' | 'titles' | 'fixed' | 'excluded'
  readonly reason: string
  readonly type: string
}

export interface PatcherRelease {
  readonly tag: string
  readonly revision: string
  readonly packageSha256: string
  readonly controls: readonly PatcherControl[]
  readonly keys: readonly PatcherKey[]
  readonly preset: PatcherSettings
}

export interface PatcherIssue {
  readonly code: string
  readonly severity: 'invalid' | 'blocking' | 'note'
  readonly field: string
  readonly message: string
}

export interface PatcherProfile {
  readonly payload: string
  readonly identifier: string
  readonly payloadType: string
  readonly included: boolean
  readonly applies: string
  readonly access: readonly string[]
  readonly sha256: string
  readonly properties: readonly {
    readonly key: string
    readonly type: string
    readonly value: unknown
    readonly source: string
  }[]
}

export interface PatcherPreview {
  readonly release: string
  readonly settings: PatcherSettings | null
  readonly issues: readonly PatcherIssue[]
  readonly rendered: {
    readonly profiles: readonly PatcherProfile[]
    readonly omissions: readonly {
      readonly key: string
      readonly reason: string
    }[]
    readonly managedLabels: readonly string[]
  } | null
}

export const appAutoPatchPreviewRelease = '4.1.0-160'

/** The App Auto-Patch choices; an absent one keeps its own default. */
export interface AppAutoPatchSettings {
  /** The longest deferral a user can choose. */
  readonly deferralMinutes?: number
  /** Days into a weekly patch cycle after which updates install. */
  readonly deadlineDays?: number
  readonly notifications?: boolean
  readonly updateWithoutLogin?: boolean
}

export const appAutoPatchBounds = {
  deferralMinutes: { minimum: 1, maximum: patcherLimits.deferralMinutes },
  deadlineDays: { minimum: 1, maximum: patcherLimits.deadlineDays },
} as const

/** What the settings change, or '' when App Auto-Patch keeps its defaults. */
export function appAutoPatchSettingsText(
  settings: AppAutoPatchSettings,
): string {
  const { deferralMinutes, deadlineDays, notifications } = settings
  return [
    deferralMinutes === undefined
      ? ''
      : `Longest deferral ${deferralMinutes} ${deferralMinutes === 1 ? 'minute' : 'minutes'}.`,
    deadlineDays === undefined
      ? ''
      : `Deadline ${deadlineDays} ${deadlineDays === 1 ? 'day' : 'days'} into a weekly cycle.`,
    notifications === undefined
      ? ''
      : `Notifications ${notifications ? 'shown' : 'hidden'}.`,
    settings.updateWithoutLogin
      ? 'Updates closed apps even when nobody is signed in.'
      : '',
  ]
    .filter((part) => part !== '')
    .join(' ')
}

function parseAppAutoPatchSettings(value: unknown): AppAutoPatchSettings {
  const settings = record(value)
  const within = (key: keyof typeof appAutoPatchBounds) => {
    if (settings[key] === undefined) return {}
    const number = whole(settings[key])
    const { minimum, maximum } = appAutoPatchBounds[key]
    return number >= minimum && number <= maximum
      ? { [key]: number }
      : invalid()
  }
  return {
    ...within('deferralMinutes'),
    ...within('deadlineDays'),
    ...(settings.notifications === undefined
      ? {}
      : { notifications: flag(settings.notifications) }),
    ...(settings.updateWithoutLogin === undefined
      ? {}
      : { updateWithoutLogin: flag(settings.updateWithoutLogin) }),
  }
}

export interface AppAutoPatchTitleSelection {
  readonly itemId: string
  readonly patcherLabel: string
}

export interface AppAutoPatchCheckedTitle extends AppAutoPatchTitleSelection {
  readonly displayName: string
  readonly targetBundleIdentifier: string
  readonly publisherTeamId: string
  readonly install: 'update'
}

export interface AppAutoPatchPreview {
  readonly titles: readonly AppAutoPatchCheckedTitle[]
  readonly release: string
  readonly installerSha256: string
  readonly contentSha256: string
  /** What installing does to an older 3.x version. The digest covers it. */
  readonly replacementNotice: string
  /** What the profile also approves on the Mac, in plain words. */
  readonly approvals: readonly string[]
  /** The preferences that let the title be updated, or '' without one. */
  readonly titlePreferencesSha256: string
  readonly ignoreExternalDrives: boolean
  readonly settings: AppAutoPatchSettings
  readonly preferences: {
    readonly domain: string
    readonly identifier: string
    readonly sha256: string
  }
  readonly scope: {
    readonly groupId: string
    readonly revision: number
    readonly asOf: string
    readonly macs: readonly {
      readonly enrolmentId: string
      readonly deviceName: string
    }[]
  } | null
}

export interface AssignmentTarget {
  readonly targetKind: 'group' | 'enrolment'
  readonly targetId: string
}

export interface AssignmentSnapshot {
  readonly optedIn: boolean
  readonly truncated: boolean
  readonly assignments: readonly (AssignmentTarget & {
    readonly id: string
    readonly name: string
    readonly effect: 'include' | 'exclude'
    readonly publicationPolicy: string
    readonly contentSha256: string
    readonly needsReview: boolean
    readonly settings: AppAutoPatchSettings
    /** The reviewed definition files are published from an approved package. */
    readonly deliveryReady: boolean
    /** Its Macs in the list below, so a lower bound when that is truncated. */
    readonly activeMacs: number
  })[]
  readonly macs: readonly AssignmentMac[]
}

export interface AssignmentMac {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly state: string
  readonly contentSha256: string
  /** The server's last rollout decision, empty before its first visit. */
  readonly rolloutState: RolloutState
  readonly rolloutReason: string
  /** How the Mac refused an install, null when it refused none. The domain and code are null when it named no error. */
  readonly rolloutFailure: {
    readonly domain: string | null
    readonly code: string | null
    readonly reason: string
    /** When the server received the Mac's answer. */
    readonly at: string
  } | null
  readonly observedInstallation: string
  /** The build in the Mac's latest usable app inventory, empty for none. */
  readonly installedBuild: string
  /** A patcher BrewMDM sent is still there without BrewMDM's preferences. */
  readonly patcherLeftBehind: boolean
  /** The Mac's own latest reading, empty before a package is sent. */
  readonly definitionFiles: DefinitionFilesState
  readonly definitionFilesObservedAt: string | null
  /** False once the reading is too old to act on. */
  readonly definitionFilesCurrent: boolean
}

/** App Auto-Patch on one Mac, for its device record. */
export interface DeviceAppAutoPatch extends AssignmentMac {
  /** The reviewed release, empty when the installed build is another one. */
  readonly installedRelease: string
  readonly titles: readonly {
    readonly itemId: string
    readonly displayName: string
    readonly state: 'reserved' | 'active' | 'stopping'
    /** That another team signed the installed app and what to do, or null. */
    readonly publisherChange: string | null
  }[]
  /** When the Mac's agent last read App Auto-Patch's state, or null. */
  readonly lastReportAt: string | null
}

const rolloutStates = [
  '',
  'held',
  'unassigned',
  'eligible',
  'withdrawal-pending',
  'withdrawn',
] as const
export type RolloutState = (typeof rolloutStates)[number]

const definitionFilesStates = [
  '',
  'unreported',
  'incomplete',
  'different',
  'helper-pending',
  'installed',
] as const
export type DefinitionFilesState = (typeof definitionFilesStates)[number]

const assignmentsPath = '/app-auto-patch/assignments'

function assignmentId(value: unknown): string {
  const id = text(value)
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
    id,
  )
    ? id
    : invalid()
}

function assignmentDigest(value: unknown): string {
  const digest = text(value)
  return digest === '' || /^[0-9a-f]{64}$/.test(digest) ? digest : invalid()
}

function parseRolloutFailure(value: unknown): AssignmentMac['rolloutFailure'] {
  if (value === null) return null
  const failure = record(value)
  return {
    domain: failure.domain === null ? null : text(failure.domain),
    code: failure.code === null ? null : text(failure.code),
    reason: text(failure.reason),
    at: text(failure.at),
  }
}

function parseAssignmentMac(mac: Record<string, unknown>): AssignmentMac {
  return {
    enrolmentId: assignmentId(mac.enrolmentId),
    deviceName: text(mac.deviceName),
    state: oneOf(mac.state, [
      'excluded',
      'assigned',
      'rollout-disabled',
      'conflict',
      'review-required',
      'unassigned',
    ]),
    contentSha256: assignmentDigest(mac.contentSha256),
    rolloutState: oneOf(mac.rolloutState, rolloutStates),
    rolloutReason: text(mac.rolloutReason),
    rolloutFailure: parseRolloutFailure(mac.rolloutFailure),
    observedInstallation: oneOf(mac.observedInstallation, [
      '',
      'unknown',
      'absent',
      'managed',
      'independent',
    ]),
    installedBuild: text(mac.installedBuild),
    patcherLeftBehind: flag(mac.patcherLeftBehind),
    definitionFiles: oneOf(mac.definitionFiles, definitionFilesStates),
    definitionFilesObservedAt:
      mac.definitionFilesObservedAt === null
        ? null
        : text(mac.definitionFilesObservedAt),
    definitionFilesCurrent: flag(mac.definitionFilesCurrent),
  }
}

export interface PatcherRevisionSummary {
  readonly revision: number
  readonly release: string
  readonly savedAt: string
  readonly savedBy: string
}

export interface PatcherRevision extends PatcherRevisionSummary {
  readonly preview: PatcherPreview
}

/** The digests of one preview's profiles; empty for one not included. */
export interface PatcherDigests {
  readonly preferencesSha256: string
  readonly notificationsSha256: string
  readonly accessSha256: string
}

export interface PatcherPublication extends PatcherDigests {
  readonly publication: number
  readonly revision: number
  readonly release: string
  readonly publishedAt: string
  readonly publishedBy: string
}

export interface PatcherView {
  readonly groups: readonly { readonly id: string; readonly label: string }[]
  readonly releases: readonly PatcherRelease[]
  readonly defaultRelease: string
  readonly maximumTitles: number
  readonly revisions: readonly PatcherRevisionSummary[]
  readonly revisionsTruncated: boolean
  readonly publications: readonly PatcherPublication[]
  readonly saveAvailable: boolean
  readonly publicationAvailable: boolean
}

/** A save or publication the server refused, with the findings that refused it. */
export class PatcherRefusal extends Error {
  readonly issues: readonly PatcherIssue[]
  constructor(issues: readonly PatcherIssue[]) {
    super('The settings were refused.')
    this.issues = issues
  }
}

const base = '/api/v1/settings/third-party-patcher'

export function createThirdPartyPatcherApi(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
) {
  const request = options.fetch ?? ((input, init) => fetch(input, init))
  const cookies = options.cookies ?? (() => document.cookie)
  const send = async (
    path: string,
    status: number,
    body?: unknown,
    signal?: AbortSignal,
  ): Promise<unknown> => {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await request(path.startsWith('/api/') ? path : base + path, {
        method: body === undefined ? 'GET' : 'POST',
        headers: {
          'X-CSRF-Token': csrf,
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        credentials: 'same-origin',
        redirect: 'error',
        ...(signal === undefined ? {} : { signal }),
      })
    } catch (error) {
      throw (
        ConsoleAPIError.fromTransportFailure(error) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (response.status === 422) {
      const refused: unknown = await response
        .clone()
        .json()
        .catch(() => null)
      if (isRecord(refused) && Array.isArray(refused.issues))
        throw new PatcherRefusal(refused.issues.map(parseIssue))
    }
    if (response.status !== status)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return (await response.json()) as unknown
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  return {
    async view(signal?: AbortSignal): Promise<PatcherView> {
      return parsePatcherView(await send('', 200, undefined, signal))
    },
    async revision(revision: number): Promise<PatcherRevision> {
      return parsePatcherRevision(await send(`/revisions/${revision}`, 200))
    },
    async preview(
      release: string,
      settings: PatcherSettings,
    ): Promise<PatcherPreview> {
      return parsePatcherPreview(
        await send('/preview', 200, { release, settings }),
      )
    },
    async previewAppAutoPatch(
      ignoreExternalDrives: boolean,
      groupId?: string,
      titles: readonly AppAutoPatchTitleSelection[] = [],
      settings: AppAutoPatchSettings = {},
    ): Promise<AppAutoPatchPreview> {
      const release = appAutoPatchPreviewRelease
      const preview = record(
        await send('/app-auto-patch/preview', 200, {
          release,
          ignoreExternalDrives,
          groupId,
          ...(titles.length === 0 ? {} : { titles }),
          ...(Object.keys(settings).length === 0 ? {} : { settings }),
        }),
      )
      const preferences = record(preview.preferences)
      const domain = text(preferences.domain)
      const identifier = text(preferences.identifier)
      const sha256 = text(preferences.sha256)
      const installerSha256 = text(preview.installerSha256)
      const contentSha256 = text(preview.contentSha256)
      const replacementNotice = text(preview.replacementNotice)
      const approvals = list(preview.approvals, text)
      const titlePreferencesSha256 = text(preview.titlePreferencesSha256)
      const reviewed = parseAppAutoPatchSettings(preview.settings)
      if (
        preview.release !== release ||
        preview.ignoreExternalDrives !== ignoreExternalDrives ||
        reviewed.deferralMinutes !== settings.deferralMinutes ||
        reviewed.deadlineDays !== settings.deadlineDays ||
        reviewed.notifications !== settings.notifications ||
        (reviewed.updateWithoutLogin ?? false) !==
          (settings.updateWithoutLogin ?? false) ||
        domain !== 'xyz.techitout.appAutoPatch' ||
        !/^[0-9a-f]{64}$/.test(sha256) ||
        !/^[0-9a-f]{64}$/.test(installerSha256) ||
        !/^[0-9a-f]{64}$/.test(contentSha256) ||
        !/^([0-9a-f]{64})?$/.test(titlePreferencesSha256) ||
        replacementNotice === '' ||
        approvals.length === 0 ||
        approvals.includes('')
      )
        return invalid()
      return {
        release,
        installerSha256,
        contentSha256,
        replacementNotice,
        approvals,
        titlePreferencesSha256,
        ignoreExternalDrives,
        settings: reviewed,
        preferences: { domain, identifier, sha256 },
        scope: parseAppAutoPatchScope(preview.scope, groupId),
        titles: parseAppAutoPatchTitles(preview.titles, titles),
      }
    },
    async assignments(signal?: AbortSignal): Promise<AssignmentSnapshot> {
      const snapshot = record(
        await send(assignmentsPath, 200, undefined, signal),
      )
      return {
        optedIn: flag(snapshot.optedIn),
        truncated: flag(snapshot.truncated),
        assignments: list(snapshot.assignments, (item) => {
          const a = record(item)
          return {
            id: assignmentId(a.id),
            targetKind: oneOf(a.targetKind, ['group', 'enrolment'] as const),
            targetId: assignmentId(a.targetId),
            name: text(a.name),
            effect: oneOf(a.effect, ['include', 'exclude'] as const),
            publicationPolicy: oneOf(a.publicationPolicy, [
              '',
              'fixed',
              'follow-published',
            ]),
            contentSha256: assignmentDigest(a.contentSha256),
            needsReview: flag(a.needsReview),
            settings: parseAppAutoPatchSettings(a.settings),
            deliveryReady: flag(a.deliveryReady),
            activeMacs: whole(a.activeMacs),
          }
        }),
        macs: list(snapshot.macs, (item) => parseAssignmentMac(record(item))),
      }
    },
    /** Reads one Mac by its enrolment. It needs only fleet.read. */
    async device(
      enrolmentId: string,
      signal?: AbortSignal,
    ): Promise<DeviceAppAutoPatch> {
      const status = record(
        await send(
          `/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/app-auto-patch`,
          200,
          undefined,
          signal,
        ),
      )
      const mac = parseAssignmentMac(status)
      if (mac.enrolmentId !== enrolmentId) return invalid()
      return {
        ...mac,
        installedRelease: text(status.installedRelease),
        titles: list(status.titles, (item) => {
          const title = record(item)
          return {
            itemId: assignmentId(title.itemId),
            displayName: text(title.displayName),
            state: oneOf(title.state, [
              'reserved',
              'active',
              'stopping',
            ] as const),
            publisherChange:
              title.publisherChange === null
                ? null
                : text(title.publisherChange),
          }
        }),
        lastReportAt:
          status.lastReportAt === null ? null : text(status.lastReportAt),
      }
    },
    async changeAssignment(
      target: AssignmentTarget,
      expectedId: string | undefined,
      action:
        | 'withdraw'
        | 'exclude'
        | { readonly preview: AppAutoPatchPreview; readonly follow: boolean },
    ): Promise<string> {
      const change =
        typeof action === 'string'
          ? { effect: action }
          : {
              effect: 'include',
              publicationPolicy: action.follow ? 'follow-published' : 'fixed',
              contentSha256: action.preview.contentSha256,
              review: {
                release: action.preview.release,
                ignoreExternalDrives: action.preview.ignoreExternalDrives,
                ...(Object.keys(action.preview.settings).length === 0
                  ? {}
                  : { settings: action.preview.settings }),
                titles: action.preview.titles.map(
                  ({ itemId, patcherLabel }) => ({ itemId, patcherLabel }),
                ),
              },
            }
      const result = record(
        await send(assignmentsPath, 200, {
          targetKind: target.targetKind,
          targetId: target.targetId,
          expectedId,
          ...change,
        }),
      )
      return assignmentId(result.id)
    },
    async save(
      release: string,
      settings: PatcherSettings,
      expectedRevision: number,
    ): Promise<PatcherRevision> {
      return parsePatcherRevision(
        await send('/revisions', 201, { release, settings, expectedRevision }),
      )
    },
    async publish(
      revision: number,
      expectedPublication: number,
      previewed: PatcherDigests,
    ): Promise<PatcherPublication> {
      return parsePublication(
        await send('/publications', 201, {
          revision,
          expectedPublication,
          preferencesSha256: previewed.preferencesSha256,
          notificationsSha256: previewed.notificationsSha256,
          accessSha256: previewed.accessSha256,
        }),
      )
    },
  }
}

export type ThirdPartyPatcherApi = ReturnType<typeof createThirdPartyPatcherApi>

function invalid(): never {
  throw ConsoleAPIError.invalidResponse()
}

function record(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : invalid()
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : invalid()
}

function whole(value: unknown): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? value
    : invalid()
}

function flag(value: unknown): boolean {
  return typeof value === 'boolean' ? value : invalid()
}

function list<T>(value: unknown, item: (entry: unknown) => T): readonly T[] {
  return Array.isArray(value) ? value.map(item) : invalid()
}

function parseAppAutoPatchTitles(
  value: unknown,
  selected: readonly AppAutoPatchTitleSelection[],
): readonly AppAutoPatchCheckedTitle[] {
  if (!Array.isArray(value) || value.length !== selected.length)
    return invalid()
  return selected.map(({ itemId, patcherLabel }, index) => {
    const entry = record(value[index])
    const displayName = text(entry.displayName)
    const targetBundleIdentifier = text(entry.targetBundleIdentifier)
    const publisherTeamId = text(entry.publisherTeamId)
    if (
      entry.itemId !== itemId ||
      entry.patcherLabel !== patcherLabel ||
      entry.install !== 'update' ||
      displayName.trim() === '' ||
      !/^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$/u.test(targetBundleIdentifier) ||
      publisherTeamId === ''
    )
      return invalid()
    return {
      itemId,
      patcherLabel,
      displayName,
      targetBundleIdentifier,
      publisherTeamId,
      install: 'update',
    }
  })
}

function parseAppAutoPatchScope(
  value: unknown,
  selectedGroup: string | undefined,
): AppAutoPatchPreview['scope'] {
  if (selectedGroup === undefined) return value === null ? null : invalid()
  const scope = record(value)
  const revision = whole(scope.revision)
  const asOf = text(scope.asOf)
  if (
    scope.groupId !== selectedGroup ||
    revision === 0 ||
    !Number.isFinite(Date.parse(asOf))
  )
    return invalid()
  const macs = list(scope.macs, (entry) => {
    const mac = record(entry)
    const enrolmentId = text(mac.enrolmentId)
    if (
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
        enrolmentId,
      )
    )
      return invalid()
    return { enrolmentId, deviceName: text(mac.deviceName) }
  })
  if (new Set(macs.map(({ enrolmentId }) => enrolmentId)).size !== macs.length)
    return invalid()
  return { groupId: selectedGroup, revision, asOf, macs }
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[]): T {
  return allowed.find((candidate) => candidate === value) ?? invalid()
}

function scalar(value: unknown): PatcherValue {
  return typeof value === 'boolean' ||
    typeof value === 'string' ||
    (typeof value === 'number' && Number.isSafeInteger(value))
    ? value
    : invalid()
}

function nullableWhole(value: unknown): number | null {
  return value === null ? null : whole(value)
}

function parseTitle(value: unknown): PatcherTitle {
  const entry = record(value)
  return {
    label: text(entry.label),
    managedBy: oneOf(entry.managedBy, ['patcher', 'other']),
    install: oneOf(entry.install, ['update', 'require', 'offer', '']),
    delayDays: nullableWhole(entry.delayDays),
  }
}

function parseSettings(value: unknown): PatcherSettings {
  const entry = record(value)
  return {
    preset: text(entry.preset),
    openWork: oneOf(entry.openWork, ['preserve', 'ask', 'close']),
    titles: list(entry.titles, parseTitle),
    values: Object.fromEntries(
      Object.entries(record(entry.values)).map(([key, item]) => [
        key,
        scalar(item),
      ]),
    ),
    notifierProfile: flag(entry.notifierProfile),
    availableSoftwareAccess: flag(entry.availableSoftwareAccess),
  }
}

function parseIssue(value: unknown): PatcherIssue {
  const entry = record(value)
  return {
    code: text(entry.code),
    severity: oneOf(entry.severity, ['invalid', 'blocking', 'note']),
    field: text(entry.field),
    message: text(entry.message),
  }
}

function parseControl(value: unknown): PatcherControl {
  const entry = record(value)
  return {
    key: text(entry.key),
    group: text(entry.group),
    label: text(entry.label),
    help: text(entry.help),
    kind: oneOf(entry.kind, ['boolean', 'integer', 'choice', 'text']),
    minimum: nullableWhole(entry.minimum),
    maximum: nullableWhole(entry.maximum),
    unit: text(entry.unit),
    choices: list(entry.choices, (item) => {
      const choice = record(item)
      return { value: scalar(choice.value), label: text(choice.label) }
    }),
    format: text(entry.format),
    preset: scalar(entry.preset),
    when: list(entry.when, (item) => {
      const condition = record(item)
      return {
        key: text(condition.key),
        value: scalar(condition.value),
        not: flag(condition.not),
      }
    }),
    whenUnmet: text(entry.whenUnmet),
  }
}

function parseRelease(value: unknown): PatcherRelease {
  const entry = record(value)
  return {
    tag: text(entry.tag),
    revision: text(entry.revision),
    packageSha256: text(entry.packageSha256),
    controls: list(entry.controls, parseControl),
    keys: list(entry.keys, (item) => {
      const key = record(item)
      return {
        key: text(key.key),
        disposition: oneOf(key.disposition, [
          'control',
          'titles',
          'fixed',
          'excluded',
        ]),
        reason: text(key.reason),
        type: text(key.type),
      }
    }),
    preset: parseSettings(entry.preset),
  }
}

export function parsePatcherPreview(value: unknown): PatcherPreview {
  const entry = record(value)
  const rendered = entry.rendered === null ? null : record(entry.rendered)
  return {
    release: text(entry.release),
    settings: entry.settings === null ? null : parseSettings(entry.settings),
    issues: list(entry.issues, parseIssue),
    rendered:
      rendered === null
        ? null
        : {
            profiles: list(rendered.profiles, (item) => {
              const profile = record(item)
              return {
                payload: text(profile.payload),
                identifier: text(profile.identifier),
                payloadType: text(profile.payloadType),
                included: flag(profile.included),
                applies: text(profile.applies),
                access: list(profile.access, text),
                sha256: text(profile.sha256),
                properties: list(profile.properties, (member) => {
                  const property = record(member)
                  return {
                    key: text(property.key),
                    type: text(property.type),
                    value: property.value,
                    source: text(property.source),
                  }
                }),
              }
            }),
            omissions: list(rendered.omissions, (item) => {
              const omission = record(item)
              return { key: text(omission.key), reason: text(omission.reason) }
            }),
            managedLabels: list(rendered.managedLabels, text),
          },
  }
}

function parseSummary(value: unknown): PatcherRevisionSummary {
  const entry = record(value)
  return {
    revision: whole(entry.revision),
    release: text(entry.release),
    savedAt: text(entry.savedAt),
    savedBy: text(entry.savedBy),
  }
}

export function parsePatcherRevision(value: unknown): PatcherRevision {
  return {
    ...parseSummary(value),
    preview: parsePatcherPreview(record(value).preview),
  }
}

function parsePublication(value: unknown): PatcherPublication {
  const entry = record(value)
  return {
    publication: whole(entry.publication),
    revision: whole(entry.revision),
    release: text(entry.release),
    publishedAt: text(entry.publishedAt),
    publishedBy: text(entry.publishedBy),
    preferencesSha256: text(entry.preferencesSha256),
    notificationsSha256: text(entry.notificationsSha256),
    accessSha256: text(entry.accessSha256),
  }
}

export function parsePatcherView(value: unknown): PatcherView {
  const entry = record(value)
  return {
    groups: list(entry.groups, (item) => {
      const group = record(item)
      return { id: text(group.id), label: text(group.label) }
    }),
    releases: list(entry.releases, parseRelease),
    defaultRelease: text(entry.defaultRelease),
    maximumTitles: whole(entry.maximumTitles),
    revisions: list(entry.revisions, parseSummary),
    revisionsTruncated: flag(entry.revisionsTruncated),
    publications: list(entry.publications, parsePublication),
    saveAvailable: flag(entry.saveAvailable),
    publicationAvailable: flag(entry.publicationAvailable),
  }
}
