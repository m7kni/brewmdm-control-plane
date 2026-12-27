import presentationLimits from '../../../../api/catalogue-presentation-limits.v1.json' with { type: 'json' }
import patcherLimits from '../../../../internal/mdm/thirdpartypatcher/thirdpartypatcher-limits.v1.json' with { type: 'json' }
import catalogueLimits from '../../../../internal/mdm/pkgcatalogue/observation/package-catalogue-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error.ts'
import {
  parseOwnership,
  type CodeOwnership,
} from '../code-ownership/ownership-model.ts'
import {
  parsePackageDeliveryStatus,
  type PackageDeliveryStatus,
} from '../mdm-package-delivery/package-delivery-api.ts'

// Strict client for the managed signed package catalogue (issue 1132). The server
// verifies every upload; nothing here decides that a package is valid.

export const versionFields = [
  'CFBundleShortVersionString',
  'CFBundleVersion',
] as const
export type VersionField = (typeof versionFields)[number]

export const refusalReasons = [
  'format',
  'integrity',
  'signature',
  'trust',
  'publisher',
  'identity',
  'target',
  'size',
  'declared-digest',
] as const
export type RefusalReason = (typeof refusalReasons)[number]

export interface CatalogueItemInput {
  readonly displayName: string
  readonly installerIdentifier: string
  readonly publisherTeamId: string
  readonly targetBundleIdentifier: string
  readonly targetVersionField: VersionField
}

interface ReleaseMinimum {
  readonly minimumMacOS: string | null
  readonly minimumMacOSSource: 'signed-distribution' | null
}

export interface RevisionRef extends ReleaseMinimum {
  readonly id: string
  readonly number: number
  readonly targetVersion: string
  readonly packageSha256: string
}

/** The one route that owns a title (#1710). */
export const deliveryRoutes = ['command', 'declaration', 'patcher'] as const
export type DeliveryRoute = (typeof deliveryRoutes)[number]

function isPatcherLabel(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= patcherLimits.labelBytes &&
    /^[a-z0-9][a-z0-9_.-]*$/.test(value)
  )
}

export function validPatcherLabel(value: unknown): value is string {
  return (
    isPatcherLabel(value) &&
    value !== 'thirdpartypatcher' &&
    value !== 'appautopatch'
  )
}

export interface CatalogueItem extends CatalogueItemInput {
  readonly id: string
  readonly activeRevision: RevisionRef | null
  readonly createdAt: string
  readonly retiredAt: string | null
  readonly deliveryRoute: DeliveryRoute
  readonly patcherLabel: string | null
}

interface NonFeedTitleFacts {
  readonly intake: 'public-archive' | 'customer-upload'
  readonly channel: 'stable'
  readonly architectures: readonly ('arm64' | 'x86_64')[]
  readonly updateOwner: 'vendor'
  readonly updateBehaviour: string
  readonly enterpriseAlternative: string
}

export interface CuratedTitle extends CatalogueItemInput {
  readonly id: string
  readonly platform: 'macOS'
  readonly eligibilitySource: 'verified-installer'
  readonly nonFeed?: NonFeedTitleFacts
  readonly releaseSource: {
    readonly discoveryUrl: string
    readonly installerUrl: string
    readonly token: string
    readonly channel: string
    readonly architectures: readonly string[]
    readonly updateOwner: string
  } | null
}

/**
 * The version fields an uploaded bundle offers, preferred first. The server
 * compares App Auto-Patch by its build, so it offers no other choice.
 */
export function versionFieldChoices(
  entry: PackageInspection['bundles'][number],
): readonly VersionField[] {
  if (entry.bundleIdentifier === 'xyz.techitout.appAutoPatch')
    return ['CFBundleVersion']
  const choices: VersionField[] = []
  if (entry.shortVersion !== '') choices.push('CFBundleShortVersionString')
  if (entry.buildVersion !== '') choices.push('CFBundleVersion')
  return choices
}

/** Match the item's verification rules, not its operator-facing name. */
export function matchesCuratedTitle(
  item: CatalogueItemInput,
  title: CuratedTitle,
): boolean {
  return (
    item.installerIdentifier === title.installerIdentifier &&
    item.publisherTeamId === title.publisherTeamId &&
    item.targetBundleIdentifier === title.targetBundleIdentifier &&
    item.targetVersionField === title.targetVersionField
  )
}

export type CuratedImportPolicy =
  | {
      readonly policy: 'manual'
      readonly curatedTitleId: null
      readonly policyChangeId: string | null
    }
  | {
      readonly policy: 'follow-latest'
      readonly curatedTitleId: string
      readonly policyChangeId: string
    }

export interface ReleaseSourceStatus {
  readonly customHost: string | null
  readonly checks: readonly {
    readonly id: string
    readonly sourceHost: string
    readonly trigger: 'manual' | 'scheduled'
    readonly checkedAt: string
    readonly status: 'observed' | 'failed'
    readonly version: string | null
    readonly reason:
      'source-unavailable' | 'source-address' | 'unsupported' | null
    readonly revisionId: string | null
  }[]
}

export type ReleaseCheck =
  | {
      readonly status: 'observed'
      readonly version: string
      readonly checkedAt: string
      readonly reason: null
    }
  | {
      readonly status: 'failed'
      readonly version: null
      readonly checkedAt: string
      readonly reason: 'source-unavailable'
    }
  | {
      readonly status: 'unsupported'
      readonly version: null
      readonly checkedAt: null
      readonly reason: null
    }

export interface Catalogue {
  readonly curatedTitles: readonly CuratedTitle[]
  readonly admission: {
    readonly state: 'available' | 'unavailable'
    readonly publisherTeams: readonly string[]
    readonly maxPackageBytes: number
  }
  readonly items: readonly CatalogueItem[]
  readonly truncated: boolean
}

export interface CatalogueRevision extends ReleaseMinimum {
  readonly id: string
  readonly itemId: string
  readonly number: number
  readonly packageSha256: string
  readonly packageSize: number
  readonly installerVersion: string
  readonly targetVersion: string
  readonly signer: {
    readonly teamId: string
    readonly commonName: string
    readonly leafSha256: string
  }
  readonly verification: {
    readonly tocChecksum: 'sha1' | 'sha256' | 'sha512'
    readonly policyVersion: string
    readonly verifierVersion: string
    readonly verifiedAt: string
    readonly revocation: 'not-checked'
    readonly signingTime: 'not-asserted'
  }
  readonly admittedAt: string
  readonly admittedByUserId: string
  readonly approval: { readonly at: string; readonly byUserId: string } | null
  readonly active: boolean
  readonly retiredAt: string | null
  // The versioned vendor HTTPS URL a Mac fetches this revision from; null
  // means no stable vendor URL; BrewMDM serves the verified stored copy.
  readonly sourceUrl: string | null
  // Provenance of the first admitted ZIP wrapper, not a delivery URL.
  readonly archiveSource?: {
    readonly downloadOrigin: string
    readonly requestedUrlSha256: string
    readonly archiveSha256: string
  }
}

export interface CataloguePromotion {
  readonly revisionId: string
  readonly previousRevisionId: string | null
  readonly promotedAt: string
  readonly promotedByUserId: string
}

export interface CataloguePresentation {
  readonly description?: string
  readonly category?: string
  readonly iconPNG?: string
}

export const itemScriptStates = ['approved', 'changed', 'archived'] as const

/** A library script that runs around the item's package on each Mac. */
export interface ItemScript {
  readonly scriptId: string
  readonly name: string
  readonly approvedRevision: number
  readonly latestRevision: number
  readonly state: (typeof itemScriptStates)[number]
}

export interface ItemScripts {
  readonly preInstall: ItemScript | null
  readonly postInstall: ItemScript | null
  readonly uninstall: ItemScript | null
}

/** The exact script revision that the caller approves. */
export interface ItemScriptChoice {
  readonly scriptId: string
  readonly revision: number
}

/** The item's scripts after a change. Null means no script. */
export type ItemScriptChoices = Readonly<
  Record<keyof ItemScripts, ItemScriptChoice | null>
>

export const scriptStages = [
  'pre-install',
  'post-install',
  'uninstall',
] as const
export type ScriptStage = (typeof scriptStages)[number]
export const scriptStepStates = [
  'waiting',
  'sent',
  'passed',
  'not-issued',
  'failed',
  'timed-out',
  'signalled',
  'interrupted',
  'interpreter-unavailable',
  'start-failed',
  'no-result',
] as const
export type ScriptStepState = (typeof scriptStepStates)[number]

/** The latest run of one of the item's scripts on one Mac. */
export interface ScriptStep {
  readonly id: string
  readonly stage: ScriptStage
  readonly scriptId: string
  readonly scriptRevision: number
  readonly state: ScriptStepState
  readonly exitCode: number | null
  readonly queuedAt: string
  readonly endedAt: string | null
  readonly retryable: boolean
}

export const macRequestStates = [
  'waiting',
  'waiting-for-script',
  'package-sent',
  'done',
  'script-failed',
  'not-installed',
  'still-installed',
  'changed',
  'expired',
  'credential-ended',
  'scope-ended',
  'offer-ended',
] as const
export type MacRequestState = (typeof macRequestStates)[number]

/** An uninstall, or an install with scripts, that someone asked for on one Mac. */
export interface MacRequest {
  readonly id: string
  readonly kind: 'install' | 'uninstall'
  readonly enrolmentId: string
  readonly deviceName?: string | null
  readonly logicalName?: string | null
  readonly modelName?: string | null
  readonly serialNumber?: string | null
  readonly revisionId: string
  readonly targetVersion: string
  readonly selfService: boolean
  readonly state: MacRequestState
  readonly requestedAt: string
  readonly endedAt: string | null
  readonly scripts: readonly ScriptStep[]
}

const scriptOutcomes = [
  'exited',
  'signalled',
  'timed-out',
  'interrupted',
  'interpreter-unavailable',
  'start-failed',
] as const

export interface ScriptStream {
  readonly text: string
  readonly truncated: boolean
}

export interface ScriptOutput {
  readonly stepId: string
  readonly outcome: (typeof scriptOutcomes)[number]
  readonly exitCode: number | null
  readonly signal: number | null
  readonly startedAt: string | null
  readonly finishedAt: string | null
  readonly stdout: ScriptStream
  readonly stderr: ScriptStream
}

export interface CatalogueItemDetail {
  readonly presentation?: CataloguePresentation
  /** Absent when no script is attached. */
  readonly scripts?: ItemScripts
  readonly item: CatalogueItem
  readonly revisions: readonly CatalogueRevision[]
  readonly nextRevisionsBefore: number | null
  readonly promotions: readonly CataloguePromotion[]
  readonly promotionsTruncated: boolean
}

export const versionPolicies = ['fixed', 'follow-approved'] as const
export type VersionPolicy = (typeof versionPolicies)[number]
export const assignmentModes = ['required', 'update-only'] as const
export type AssignmentMode = (typeof assignmentModes)[number]
export const updateTimingDays = catalogueLimits.updateTimingDays
export const assignmentTargetKinds = ['enrolment', 'group'] as const
export type AssignmentTargetKind = (typeof assignmentTargetKinds)[number]

// One state per assigned enrolment (issue 1132 AC5). acknowledged means the Mac
// accepted the install command, never that it is installed; only verified
// means the desired version was observed.
export const assignmentStates = [
  'conflict',
  'no-approved-revision',
  'ineligible',
  'queued',
  'acknowledged',
  'verified',
  'not-verified',
  'awaiting-inventory',
  'waiting-for-prerequisite',
  'install-pending',
  'update-pending',
  'retry-pending',
  'retry-exhausted',
  'not-installed-update-only',
  'waiting-for-release-delay',
  'waiting-for-process-evidence',
  'waiting-for-app-to-close',
  'other-delivery-in-progress',
  'newer-installed',
  'incomparable',
  'awaiting-hosted-delivery',
  'pre-install-pending',
  'pre-install-failed',
  'post-install-pending',
  'post-install-failed',
  'script-approval-needed',
  'script-agent-needed',
] as const
export type AssignmentState = (typeof assignmentStates)[number]
export const ineligibleReasons = [
  'enrolment-absent',
  'enrolment-disabled',
  'user-channel',
  'unsupported-platform',
  'missing-issued-rights',
  'authentication-unknown',
  'queue-refused',
  'unsupported-update-owner',
] as const
export type IneligibleReason = (typeof ineligibleReasons)[number]
export const attemptOutcomes = [
  'in-progress',
  'verified',
  'not-verified',
  'refused',
  'lost',
] as const

export interface AssignmentInput {
  readonly targetKind: AssignmentTargetKind
  readonly targetId: string
  readonly versionPolicy: VersionPolicy
  readonly revisionId?: string
  readonly mode?: AssignmentMode
  readonly releaseDelayDays?: number
  readonly deadlineDays?: number
  readonly prerequisiteItemId?: string
  readonly minimumOsVersion?: string
}

export interface CatalogueAssignment {
  readonly id: string
  readonly itemId: string
  readonly targetKind: AssignmentTargetKind
  readonly targetId: string
  readonly versionPolicy: VersionPolicy
  readonly revisionId: string | null
  readonly mode: AssignmentMode
  readonly releaseDelayDays: number
  readonly deadlineDays: number
  readonly prerequisiteItemId?: string
  readonly minimumOsVersion?: string
  readonly createdAt: string
  readonly createdByUserId: string
  readonly withdrawnAt: string | null
  readonly withdrawnByUserId: string | null
  readonly ownership?: CodeOwnership
}

export interface CatalogueAssignments {
  readonly items: readonly CatalogueAssignment[]
  readonly truncated: boolean
}

export interface CatalogueAttempt {
  readonly number: number
  readonly reason: 'install' | 'update' | 'retry'
  readonly revisionId: string
  readonly queuedAt: string
  readonly dispatchedAt?: string
  readonly dispatchReason?: 'deadline-reached' | 'app-not-running'
  readonly outcome: (typeof attemptOutcomes)[number]
  readonly failureReason: string | null
  readonly delivery: PackageDeliveryStatus
}

export type PrerequisiteWait =
  | {
      readonly reason:
        | 'app-not-installed'
        | 'app-inventory-unavailable'
        | 'app-script-unfinished'
      readonly itemId: string
      readonly observedAt?: string
    }
  | {
      readonly reason: 'os-inventory-unavailable'
      readonly minimumOsVersion: string
      readonly observedAt?: never
    }
  | {
      readonly reason: 'os-below-minimum'
      readonly minimumOsVersion: string
      readonly observedOsVersion: string
      readonly observedAt: string
    }

const appReportKinds = ['pending-app', 'patcher-progress'] as const
const pendingAppFacts = ['running', 'not-running'] as const
const patcherProgressFacts = [
  'detected',
  'staged',
  'deferred',
  'attempted',
  'failed',
] as const

type AppReportingEvidence = {
  readonly installedInventory: CatalogueTargetStatus['observation']
} & (
  | { readonly result: 'unknown' }
  | {
      readonly result: 'observed'
      readonly kind: (typeof appReportKinds)[number]
      readonly fact:
        (typeof pendingAppFacts)[number] | (typeof patcherProgressFacts)[number]
      readonly sampledAt: string
      readonly observedAt: string
    }
)

export interface CatalogueTargetStatus {
  readonly enrolmentId: string
  readonly assignmentIds: readonly string[]
  readonly desired: {
    readonly revisionId: string
    readonly revisionNumber: number
    readonly targetVersion: string
  } | null
  readonly state: AssignmentState
  readonly verifiedBy: 'delivery' | 'inventory' | null
  readonly ineligibleReason: IneligibleReason | null
  readonly prerequisite?: PrerequisiteWait
  readonly appReporting?: AppReportingEvidence
  /** Absent when no script was asked for on this Mac. */
  readonly scripts?: readonly ScriptStep[]
  readonly releaseReadyAt?: string
  readonly deadlineAt?: string
  readonly overdue?: boolean
  readonly observation: {
    readonly state: 'reported' | 'absent' | 'unknown'
    readonly version: string | null
    readonly observedAt: string | null
  }
  readonly latestAttempt: CatalogueAttempt | null
  readonly desiredAttempts: number
  readonly retryable: boolean
}

export interface CatalogueAssignmentStatus {
  readonly itemId: string
  readonly delivery: 'available' | 'unavailable'
  readonly targets: readonly CatalogueTargetStatus[]
  readonly nextAfter: string | null
}

export interface CatalogueReconcileFailure {
  readonly enrolmentId: string
  readonly code: 'reconcile-failed'
}

export interface CatalogueReconcileResult extends CatalogueAssignmentStatus {
  readonly queued: number
  readonly inventoryRequested: number
  readonly failures: readonly CatalogueReconcileFailure[]
}

export type UploadOutcome =
  | { readonly kind: 'admitted'; readonly revision: CatalogueRevision }
  | { readonly kind: 'refused'; readonly reason: RefusalReason }
  | { readonly kind: 'source-unavailable' }

export interface PackageInspection {
  readonly installerIdentifier: string
  readonly publisherTeamId: string
  readonly packageSha256: string
  readonly bundles: readonly {
    readonly bundleIdentifier: string
    readonly shortVersion: string
    readonly buildVersion: string
  }[]
}

/** An admitted package of the reviewed App Auto-Patch definition files. */
export interface DefinitionsPackage {
  readonly itemId: string
  readonly revisionId: string
  readonly number: number
  readonly installerIdentifier: string
  readonly installerVersion: string
  readonly publisherTeamId: string
  readonly signerCommonName: string
  readonly packageSha256: string
  readonly packageSize: number
  readonly admittedAt: string
  readonly admittedByUserId: string
  readonly approval: { readonly at: string; readonly byUserId: string } | null
  readonly current: boolean
}

export interface Definitions {
  readonly admission: Catalogue['admission']
  readonly source: string
  readonly files: readonly {
    readonly path: string
    readonly size: number
    readonly sha256: string
  }[]
  readonly packages: readonly DefinitionsPackage[]
  readonly truncated: boolean
}

type IntakeChoice = Pick<
  CatalogueItemInput,
  'displayName' | 'targetBundleIdentifier' | 'targetVersionField'
>

type PackageRefusal = Extract<UploadOutcome, { kind: 'refused' }>

function packageRefusal(value: unknown): PackageRefusal | null {
  if (value === null || typeof value !== 'object') return null
  const record = value as Record<string, unknown>
  return record.error === 'package-refused'
    ? { kind: 'refused', reason: one(record.reason, refusalReasons) }
    : null
}

export interface PackageCatalogueTransport {
  readonly multipart: (
    path: string,
    body: FormData,
    statuses: readonly number[],
  ) => Promise<unknown>
  readonly read: (path: string) => Promise<unknown>
  readonly readBlob: (path: string) => Promise<Blob>
  readonly submit: (
    path: string,
    body: unknown,
    statuses: readonly number[],
  ) => Promise<unknown>
  readonly upload: (
    path: string,
    body: Blob,
    statuses: readonly number[],
  ) => Promise<unknown>
}

const base = '/api/v1/mdm/package-catalogue'

export function createPackageCatalogueAPI(
  transport: PackageCatalogueTransport,
) {
  const itemPath = (id: string) => {
    if (!isUUID(id)) fail()
    return `${base}/items/${encodeURIComponent(id)}`
  }
  const revisionPath = (item: string, revision: string) => {
    if (!isUUID(revision)) fail()
    return `${itemPath(item)}/revisions/${encodeURIComponent(revision)}`
  }
  const importRevision = async (
    item: string,
    body: unknown,
  ): Promise<UploadOutcome> => {
    const value = await transport.submit(
      `${itemPath(item)}/revisions`,
      body,
      [200, 201, 422],
    )
    if (value !== null && typeof value === 'object') {
      const error = (value as Record<string, unknown>).error
      if (error === 'source-unavailable') return { kind: 'source-unavailable' }
      if (error === 'package-refused') {
        const reason = (value as Record<string, unknown>).reason
        return { kind: 'refused', reason: one(reason, refusalReasons) }
      }
    }
    const revision = parseRevision(value)
    if (revision.itemId !== item) fail()
    return { kind: 'admitted', revision }
  }
  return {
    async read(search?: string): Promise<Catalogue> {
      const query = search ? `?${new URLSearchParams({ search })}` : ''
      return parseCatalogue(await transport.read(base + query))
    },
    async readItem(id: string, before?: number): Promise<CatalogueItemDetail> {
      const query =
        before === undefined
          ? ''
          : Number.isSafeInteger(before) && before > 0
            ? `?revisionsBefore=${before}`
            : fail()
      return parseItemDetail(await transport.read(itemPath(id) + query), id)
    },
    async renameItem(id: string, displayName: string): Promise<CatalogueItem> {
      const item = parseItem(
        await transport.submit(
          `${itemPath(id)}/rename`,
          { displayName },
          [200],
        ),
      )
      if (item.id !== id || item.displayName !== displayName) fail()
      return item
    },
    async setDeliveryRoute(
      id: string,
      deliveryRoute: DeliveryRoute,
    ): Promise<CatalogueItem> {
      const item = parseItem(
        await transport.submit(
          `${itemPath(id)}/delivery-route`,
          { deliveryRoute },
          [200],
        ),
      )
      if (item.id !== id || item.deliveryRoute !== deliveryRoute) fail()
      return item
    },
    // Naming a script approves that exact revision. Null detaches it.
    async setScripts(
      id: string,
      choices: ItemScriptChoices,
    ): Promise<ItemScripts> {
      const scripts = parseItemScripts(
        await transport.submit(`${itemPath(id)}/scripts`, choices, [200]),
      )
      if (
        !holdsScript(scripts.preInstall, choices.preInstall) ||
        !holdsScript(scripts.postInstall, choices.postInstall) ||
        !holdsScript(scripts.uninstall, choices.uninstall)
      )
        fail()
      return scripts
    },
    async setPatcherLabel(
      id: string,
      patcherLabel: string | null,
    ): Promise<CatalogueItem> {
      if (patcherLabel !== null && !validPatcherLabel(patcherLabel)) fail()
      const item = parseItem(
        await transport.submit(
          `${itemPath(id)}/patcher-label`,
          { patcherLabel },
          [200],
        ),
      )
      if (
        item.id !== id ||
        item.retiredAt !== null ||
        item.patcherLabel !== patcherLabel ||
        (patcherLabel !== null && item.deliveryRoute !== 'patcher')
      )
        fail()
      return item
    },
    async retireItem(id: string): Promise<CatalogueItem> {
      const item = parseItem(
        await transport.submit(`${itemPath(id)}/retirement`, {}, [200]),
      )
      if (item.id !== id || item.retiredAt === null) fail()
      return item
    },
    async retireRevision(
      itemId: string,
      revision: CatalogueRevision,
    ): Promise<CatalogueRevision> {
      if (revision.itemId !== itemId) fail()
      const packageSha256 = digest(revision.packageSha256)
      const retired = parseRevision(
        await transport.submit(
          `${revisionPath(itemId, revision.id)}/retirement`,
          { packageSha256 },
          [200],
        ),
      )
      if (
        retired.itemId !== itemId ||
        retired.id !== revision.id ||
        retired.packageSha256 !== packageSha256 ||
        retired.retiredAt === null
      )
        fail()
      return retired
    },
    async setPresentation(
      id: string,
      value: CataloguePresentation,
    ): Promise<CataloguePresentation> {
      return parsePresentation(
        await transport.submit(`${itemPath(id)}/presentation`, value, [200]),
      )
    },
    async createItem(input: CatalogueItemInput): Promise<CatalogueItem> {
      const item = parseItem(
        await transport.submit(`${base}/items`, input, [200, 201]),
      )
      if (
        item.installerIdentifier !== input.installerIdentifier ||
        item.targetBundleIdentifier !== input.targetBundleIdentifier
      )
        fail()
      return item
    },
    async inspect(file: Blob): Promise<PackageInspection | PackageRefusal> {
      const value = await transport.upload(
        `${base}/items/inspection`,
        file,
        [200, 422],
      )
      return packageRefusal(value) ?? parseInspection(value)
    },
    async createFromPackage(
      file: File,
      inspection: PackageInspection,
      choice: IntakeChoice,
    ): Promise<CatalogueItem | PackageRefusal> {
      const body = new FormData()
      body.append(
        'metadata',
        JSON.stringify({ ...choice, packageSha256: inspection.packageSha256 }),
      )
      body.append('package', file)
      const value = await transport.multipart(
        `${base}/items/from-package`,
        body,
        [200, 201, 422],
      )
      const refused = packageRefusal(value)
      if (refused !== null) return refused
      const item = parseItem(value)
      if (
        item.displayName !== choice.displayName ||
        item.installerIdentifier !== inspection.installerIdentifier ||
        item.publisherTeamId !== inspection.publisherTeamId ||
        item.targetBundleIdentifier !== choice.targetBundleIdentifier ||
        item.targetVersionField !== choice.targetVersionField
      )
        fail()
      return item
    },
    async readDefinitions(): Promise<Definitions> {
      return parseDefinitions(await transport.read(`${base}/definitions`))
    },
    async uploadDefinitions(
      file: Blob,
    ): Promise<DefinitionsPackage | PackageRefusal> {
      const value = await transport.upload(
        `${base}/definitions`,
        file,
        [200, 201, 422],
      )
      return packageRefusal(value) ?? parseDefinitionsPackage(value)
    },
    async approveDefinitions(
      admitted: DefinitionsPackage,
    ): Promise<DefinitionsPackage> {
      const { itemId, revisionId, packageSha256 } = admitted
      if (!isUUID(itemId) || !isUUID(revisionId)) fail()
      const approved = parseDefinitionsPackage(
        await transport.submit(
          `${base}/definitions/${itemId}/revisions/${revisionId}/approval`,
          { packageSha256 },
          [200],
        ),
      )
      if (
        approved.revisionId !== revisionId ||
        approved.packageSha256 !== packageSha256 ||
        approved.approval === null
      )
        fail()
      return approved
    },
    async upload(item: string, file: Blob): Promise<UploadOutcome> {
      const value = await transport.upload(
        `${itemPath(item)}/revisions`,
        file,
        [200, 201, 422],
      )
      if (
        value !== null &&
        typeof value === 'object' &&
        (value as Record<string, unknown>).error === 'package-refused'
      ) {
        const reason = (value as Record<string, unknown>).reason
        return { kind: 'refused', reason: one(reason, refusalReasons) }
      }
      const revision = parseRevision(value)
      if (revision.itemId !== item) fail()
      return { kind: 'admitted', revision }
    },
    // importFromURL asks the server to fetch a vendor HTTPS URL and admit the
    // package exactly as an upload (issue 1606).
    async importFromURL(
      item: string,
      sourceUrl: string,
      packageSha256?: string,
    ): Promise<UploadOutcome> {
      if (!httpsURL(sourceUrl)) fail()
      if (packageSha256 !== undefined) digest(packageSha256)
      return importRevision(
        item,
        packageSha256 === undefined
          ? { sourceUrl }
          : { sourceUrl, packageSha256 },
      )
    },
    async checkCuratedRelease(item: string): Promise<ReleaseCheck> {
      const r = exact(
        await transport.submit(`${itemPath(item)}/release-check`, {}, [200]),
        ['status', 'version', 'checkedAt', 'reason'],
      )
      switch (r.status) {
        case 'observed':
          if (r.reason !== null) fail()
          return {
            status: r.status,
            version: text(r.version),
            checkedAt: time(r.checkedAt),
            reason: null,
          }
        case 'failed':
          if (r.version !== null || r.reason !== 'source-unavailable') fail()
          return {
            status: r.status,
            version: null,
            checkedAt: time(r.checkedAt),
            reason: r.reason,
          }
        case 'unsupported':
          if (r.version !== null || r.reason !== null || r.checkedAt !== null)
            fail()
          return {
            status: r.status,
            version: null,
            checkedAt: null,
            reason: null,
          }
        default:
          return fail()
      }
    },
    async readCuratedPolicy(item: string): Promise<CuratedImportPolicy> {
      return parseCuratedPolicy(
        await transport.read(`${itemPath(item)}/curated-policy`),
      )
    },
    async setCuratedPolicy(
      item: string,
      policy: CuratedImportPolicy['policy'],
      curatedTitleId: string,
      expectedPolicyChangeId: string | null,
    ): Promise<CuratedImportPolicy> {
      const result = parseCuratedPolicy(
        await transport.submit(
          `${itemPath(item)}/curated-policy`,
          { policy, curatedTitleId, expectedPolicyChangeId },
          [200],
        ),
      )
      if (
        result.policy !== policy ||
        result.policyChangeId === null ||
        result.policyChangeId === expectedPolicyChangeId ||
        (policy === 'follow-latest' && result.curatedTitleId !== curatedTitleId)
      )
        fail()
      return result
    },
    async readReleaseSource(item: string): Promise<ReleaseSourceStatus> {
      const r = exact(
        await transport.read(`${itemPath(item)}/release-source`),
        ['customHost', 'checks'],
      )
      return {
        customHost: r.customHost === null ? null : text(r.customHost),
        checks: array(r.checks, (value) => {
          const check = exact(value, [
            'id',
            'sourceHost',
            'trigger',
            'checkedAt',
            'status',
            'version',
            'reason',
            'revisionId',
          ])
          const status = one(check.status, ['observed', 'failed'] as const)
          const version = check.version === null ? null : text(check.version)
          const reason =
            check.reason === null
              ? null
              : one(check.reason, [
                  'source-unavailable',
                  'source-address',
                  'unsupported',
                ] as const)
          const revisionId =
            check.revisionId === null ? null : uuid(check.revisionId)
          if (
            status === 'observed'
              ? version === null || reason !== null
              : reason === null || revisionId !== null
          )
            fail()
          return {
            id: uuid(check.id),
            sourceHost: text(check.sourceHost),
            trigger: one(check.trigger, ['manual', 'scheduled'] as const),
            checkedAt: time(check.checkedAt),
            status,
            version,
            reason,
            revisionId,
          }
        }),
      }
    },
    async setReleaseSource(
      item: string,
      sourceUrl: string,
      packageSha256?: string,
    ): Promise<void> {
      if (sourceUrl !== '' && !httpsURL(sourceUrl)) fail()
      if (packageSha256 !== undefined) digest(packageSha256)
      exact(
        await transport.submit(
          `${itemPath(item)}/release-source`,
          packageSha256 === undefined
            ? { sourceUrl }
            : { sourceUrl, packageSha256 },
          [200],
        ),
        [],
      )
    },
    async importSavedRelease(item: string): Promise<UploadOutcome> {
      return importRevision(item, { savedSource: true })
    },
    async importCuratedRelease(
      item: string,
      curatedTitleId: string,
    ): Promise<UploadOutcome> {
      return importRevision(item, { curatedTitleId })
    },
    async approve(
      item: string,
      revision: CatalogueRevision,
    ): Promise<CatalogueRevision> {
      const approved = parseRevision(
        await transport.submit(
          `${revisionPath(item, revision.id)}/approval`,
          { packageSha256: revision.packageSha256 },
          [200],
        ),
      )
      if (approved.id !== revision.id || approved.approval === null) fail()
      return approved
    },
    async promote(
      item: string,
      revision: CatalogueRevision,
    ): Promise<CatalogueItem> {
      const promoted = parseItem(
        await transport.submit(
          `${itemPath(item)}/promotion`,
          { revisionId: revision.id, packageSha256: revision.packageSha256 },
          [200],
        ),
      )
      if (promoted.id !== item || promoted.activeRevision?.id !== revision.id)
        fail()
      return promoted
    },
    async download(item: string, revision: string): Promise<Blob> {
      return transport.readBlob(`${revisionPath(item, revision)}/package`)
    },
    async readAssignments(item: string): Promise<CatalogueAssignments> {
      const r = exact(await transport.read(`${itemPath(item)}/assignments`), [
        'items',
        'truncated',
      ])
      const items = array(r.items, parseAssignment)
      if (
        typeof r.truncated !== 'boolean' ||
        items.some((assignment) => assignment.itemId !== item)
      )
        fail()
      return { items, truncated: r.truncated }
    },
    async assign(
      item: string,
      input: AssignmentInput,
    ): Promise<CatalogueAssignment> {
      if (
        !isUUID(input.targetId) ||
        (input.versionPolicy === 'fixed') !==
          (input.revisionId !== undefined) ||
        (input.revisionId !== undefined && !isUUID(input.revisionId)) ||
        (input.prerequisiteItemId !== undefined &&
          !isUUID(input.prerequisiteItemId))
      )
        fail()
      const assignment = parseAssignment(
        await transport.submit(
          `${itemPath(item)}/assignments`,
          input,
          [200, 201],
        ),
      )
      if (
        assignment.itemId !== item ||
        assignment.targetId !== input.targetId ||
        assignment.versionPolicy !== input.versionPolicy ||
        assignment.mode !== (input.mode ?? 'required') ||
        assignment.releaseDelayDays !== (input.releaseDelayDays ?? 0) ||
        assignment.deadlineDays !== (input.deadlineDays ?? 0) ||
        assignment.prerequisiteItemId !== input.prerequisiteItemId ||
        assignment.minimumOsVersion !== input.minimumOsVersion ||
        assignment.withdrawnAt !== null
      )
        fail()
      return assignment
    },
    async withdraw(
      item: string,
      assignment: string,
    ): Promise<CatalogueAssignment> {
      if (!isUUID(assignment)) fail()
      const withdrawn = parseAssignment(
        await transport.submit(
          `${itemPath(item)}/assignments/${encodeURIComponent(assignment)}/withdrawal`,
          {},
          [200],
        ),
      )
      if (withdrawn.id !== assignment || withdrawn.withdrawnAt === null) fail()
      return withdrawn
    },
    async readStatus(
      item: string,
      after?: string,
    ): Promise<CatalogueAssignmentStatus> {
      if (after !== undefined && !isUUID(after)) fail()
      const query =
        after === undefined ? '' : `?after=${encodeURIComponent(after)}`
      return parseAssignmentStatus(
        await transport.read(`${itemPath(item)}/assignment-status${query}`),
        item,
      )
    },
    async retryDeliveries(
      item: string,
      deliveryIds: readonly string[],
      assignmentId?: string,
    ): Promise<number> {
      if (
        deliveryIds.length === 0 ||
        !deliveryIds.every(isUUID) ||
        (assignmentId === undefined
          ? deliveryIds.length !== 1
          : !isUUID(assignmentId))
      )
        fail()
      const result = exact(
        await transport.submit(
          `${itemPath(item)}/delivery-retries`,
          assignmentId === undefined
            ? { deliveryIds }
            : { assignmentId, deliveryIds },
          [200],
        ),
        ['reset'],
      )
      const reset = count(result.reset)
      return reset <= deliveryIds.length ? reset : fail()
    },
    async retryScriptStep(item: string, step: string): Promise<boolean> {
      if (!isUUID(step)) fail()
      const { reset } = exact(
        await transport.submit(
          `${itemPath(item)}/script-steps/${step}/retry`,
          {},
          [200],
        ),
        ['reset'],
      )
      return typeof reset === 'boolean' ? reset : fail()
    },
    // Runs the item's uninstall script on one Mac. An open uninstall is returned.
    async uninstallFromMac(
      item: string,
      enrolmentId: string,
    ): Promise<MacRequest> {
      if (!isUUID(enrolmentId)) fail()
      const asked = parseMacRequest(
        await transport.submit(
          `${itemPath(item)}/uninstall`,
          { enrolmentId },
          [202],
        ),
      )
      if (asked.kind !== 'uninstall' || asked.enrolmentId !== enrolmentId)
        fail()
      return asked
    },
    async readMacRequests(item: string): Promise<readonly MacRequest[]> {
      const { items } = exact(
        await transport.read(`${itemPath(item)}/mac-requests`),
        ['items'],
      )
      return Array.isArray(items) ? items.map(parseMacRequest) : fail()
    },
    async readScriptOutput(item: string, step: string): Promise<ScriptOutput> {
      if (!isUUID(step)) fail()
      const output = parseScriptOutput(
        await transport.read(`${itemPath(item)}/script-steps/${step}/output`),
      )
      if (output.stepId !== step) fail()
      return output
    },
    async reconcile(
      item: string,
      after?: string,
    ): Promise<CatalogueReconcileResult> {
      if (after !== undefined && !isUUID(after)) fail()
      return parseReconcileResult(
        await transport.submit(
          `${itemPath(item)}/reconciliation`,
          after === undefined ? {} : { after },
          [200],
        ),
        item,
      )
    },
  }
}
export type PackageCatalogueAPI = ReturnType<typeof createPackageCatalogueAPI>

function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
function exact(
  value: unknown,
  keys: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return fail()
  const record = value as Record<string, unknown>
  if (
    keys.some((key) => !Object.hasOwn(record, key)) ||
    Object.keys(record).some(
      (key) => !keys.includes(key) && !optional.includes(key),
    )
  )
    fail()
  return record
}
function isUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)
  )
}
function uuid(value: unknown): string {
  return isUUID(value) ? value : fail()
}
function parseCuratedPolicy(value: unknown): CuratedImportPolicy {
  const r = exact(value, ['policy', 'curatedTitleId', 'policyChangeId'])
  const policyChangeId =
    r.policyChangeId === null ? null : uuid(r.policyChangeId)
  if (policyChangeId === '00000000-0000-0000-0000-000000000000') fail()
  if (r.policy === 'manual' && r.curatedTitleId === null)
    return { policy: r.policy, curatedTitleId: null, policyChangeId }
  if (r.policy === 'follow-latest' && policyChangeId !== null)
    return {
      policy: r.policy,
      curatedTitleId: text(r.curatedTitleId),
      policyChangeId,
    }
  return fail()
}

function time(value: unknown): string {
  return typeof value === 'string' &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
      value,
    ) &&
    Number.isFinite(Date.parse(value))
    ? value
    : fail()
}
function text(value: unknown): string {
  return typeof value === 'string' && value !== '' && value.length <= 255
    ? value
    : fail()
}
export function httpsURL(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 2048) return false
  try {
    const url = new URL(value)
    return (
      url.protocol === 'https:' &&
      url.hostname !== '' &&
      url.username === '' &&
      url.password === '' &&
      url.search === '' &&
      url.hash === '' &&
      url.pathname.length > 1
    )
  } catch {
    return false
  }
}
function digest(value: unknown): string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)
    ? value
    : fail()
}
function team(value: unknown): string {
  return typeof value === 'string' && /^[A-Z0-9]{10}$/.test(value)
    ? value
    : fail()
}
function positive(value: unknown): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
    ? value
    : fail()
}
function one<T extends string>(value: unknown, choices: readonly T[]): T {
  return choices.includes(value as T) ? (value as T) : fail()
}
function array<T>(value: unknown, parse: (item: unknown) => T): T[] {
  return Array.isArray(value) ? value.map(parse) : fail()
}

function parseReleaseMinimum({
  minimumMacOS,
  minimumMacOSSource,
}: Record<string, unknown>): ReleaseMinimum {
  if (minimumMacOS === null && minimumMacOSSource === null)
    return { minimumMacOS, minimumMacOSSource }
  if (
    minimumMacOSSource !== 'signed-distribution' ||
    typeof minimumMacOS !== 'string' ||
    !/^[1-9][0-9]{0,2}(?:\.(?:0|[1-9][0-9]{0,2})){0,2}$/.test(minimumMacOS)
  )
    fail()
  return { minimumMacOS, minimumMacOSSource }
}

function parseRevisionRef(value: unknown): RevisionRef {
  const r = exact(value, [
    'id',
    'number',
    'targetVersion',
    'packageSha256',
    'minimumMacOS',
    'minimumMacOSSource',
  ])
  return {
    ...parseReleaseMinimum(r),
    id: uuid(r.id),
    number: positive(r.number),
    targetVersion: text(r.targetVersion),
    packageSha256: digest(r.packageSha256),
  }
}

function parseInspection(value: unknown): PackageInspection {
  const r = exact(value, [
    'installerIdentifier',
    'publisherTeamId',
    'packageSha256',
    'bundles',
  ])
  const bundles = array(r.bundles, (entry) => {
    const b = exact(entry, ['bundleIdentifier', 'shortVersion', 'buildVersion'])
    const shortVersion = b.shortVersion === '' ? '' : text(b.shortVersion)
    const buildVersion = b.buildVersion === '' ? '' : text(b.buildVersion)
    if (shortVersion === '' && buildVersion === '') fail()
    return {
      bundleIdentifier: text(b.bundleIdentifier),
      shortVersion,
      buildVersion,
    }
  })
  if (
    bundles.length === 0 ||
    new Set(bundles.map((b) => b.bundleIdentifier)).size !== bundles.length
  )
    fail()
  return {
    installerIdentifier: text(r.installerIdentifier),
    publisherTeamId: team(r.publisherTeamId),
    packageSha256: digest(r.packageSha256),
    bundles,
  }
}

export function parseItem(value: unknown): CatalogueItem {
  const r = exact(value, [
    'id',
    'displayName',
    'installerIdentifier',
    'publisherTeamId',
    'targetBundleIdentifier',
    'targetVersionField',
    'activeRevision',
    'createdAt',
    'retiredAt',
    'deliveryRoute',
    'patcherLabel',
  ])
  const retiredAt = r.retiredAt === null ? null : time(r.retiredAt)
  if (retiredAt !== null && r.activeRevision !== null) fail()
  return {
    id: uuid(r.id),
    displayName: text(r.displayName),
    installerIdentifier: text(r.installerIdentifier),
    publisherTeamId: team(r.publisherTeamId),
    targetBundleIdentifier: text(r.targetBundleIdentifier),
    targetVersionField: one(r.targetVersionField, versionFields),
    activeRevision:
      r.activeRevision === null ? null : parseRevisionRef(r.activeRevision),
    createdAt: time(r.createdAt),
    retiredAt,
    deliveryRoute: one(r.deliveryRoute, deliveryRoutes),
    patcherLabel:
      r.patcherLabel === null || isPatcherLabel(r.patcherLabel)
        ? r.patcherLabel
        : fail(),
  }
}

function parseNonFeedTitleFacts(value: unknown): NonFeedTitleFacts {
  const r = exact(value, [
    'intake',
    'channel',
    'architectures',
    'updateOwner',
    'updateBehaviour',
    'enterpriseAlternative',
  ])
  const architectures = array(r.architectures, (arch) =>
    one(arch, ['arm64', 'x86_64'] as const),
  )
  if (
    architectures.length === 0 ||
    new Set(architectures).size !== architectures.length
  )
    fail()
  return {
    intake: one(r.intake, ['public-archive', 'customer-upload'] as const),
    channel: one(r.channel, ['stable'] as const),
    architectures,
    updateOwner: one(r.updateOwner, ['vendor'] as const),
    updateBehaviour: text(r.updateBehaviour),
    enterpriseAlternative: text(r.enterpriseAlternative),
  }
}

function parseCuratedTitle(value: unknown): CuratedTitle {
  const r = exact(
    value,
    [
      'id',
      'displayName',
      'installerIdentifier',
      'publisherTeamId',
      'targetBundleIdentifier',
      'targetVersionField',
      'platform',
      'eligibilitySource',
      'releaseSource',
    ],
    ['nonFeed'],
  )
  const nonFeed = Object.hasOwn(r, 'nonFeed')
    ? parseNonFeedTitleFacts(r.nonFeed)
    : undefined
  if (nonFeed !== undefined && r.releaseSource !== null) fail()
  let releaseSource: CuratedTitle['releaseSource'] = null
  if (r.releaseSource !== null) {
    const source = exact(r.releaseSource, [
      'discoveryUrl',
      'installerUrl',
      'token',
      'channel',
      'architectures',
      'updateOwner',
    ])
    if (!httpsURL(source.discoveryUrl) || !httpsURL(source.installerUrl)) fail()
    releaseSource = {
      discoveryUrl: source.discoveryUrl,
      installerUrl: source.installerUrl,
      token: text(source.token),
      channel: text(source.channel),
      architectures: array(source.architectures, text),
      updateOwner: text(source.updateOwner),
    }
  }
  return {
    id: text(r.id),
    displayName: text(r.displayName),
    installerIdentifier: text(r.installerIdentifier),
    publisherTeamId: team(r.publisherTeamId),
    targetBundleIdentifier: text(r.targetBundleIdentifier),
    targetVersionField: one(r.targetVersionField, versionFields),
    platform: one(r.platform, ['macOS'] as const),
    eligibilitySource: one(r.eligibilitySource, [
      'verified-installer',
    ] as const),
    releaseSource,
    ...(nonFeed === undefined ? {} : { nonFeed }),
  }
}

export function parseCatalogue(value: unknown): Catalogue {
  const r = exact(value, ['admission', 'items', 'truncated', 'curatedTitles'])
  if (typeof r.truncated !== 'boolean') fail()
  return {
    admission: parseAdmission(r.admission),
    items: array(r.items, parseItem),
    curatedTitles: array(r.curatedTitles, parseCuratedTitle),
    truncated: r.truncated,
  }
}

function parseAdmission(value: unknown): Catalogue['admission'] {
  const admission = exact(value, ['state', 'publisherTeams', 'maxPackageBytes'])
  const state = one(admission.state, ['available', 'unavailable'] as const)
  const publisherTeams = array(admission.publisherTeams, team)
  const max = admission.maxPackageBytes
  if (
    typeof max !== 'number' ||
    !Number.isSafeInteger(max) ||
    max < 0 ||
    (state === 'unavailable') !== (publisherTeams.length === 0)
  )
    fail()
  return { state, publisherTeams, maxPackageBytes: max }
}

function parseDefinitionsPackage(value: unknown): DefinitionsPackage {
  const r = exact(value, [
    'itemId',
    'revisionId',
    'number',
    'installerIdentifier',
    'installerVersion',
    'publisherTeamId',
    'signerCommonName',
    'packageSha256',
    'packageSize',
    'admittedAt',
    'admittedByUserId',
    'approval',
    'current',
  ])
  let approval: DefinitionsPackage['approval'] = null
  if (r.approval !== null) {
    const a = exact(r.approval, ['at', 'byUserId'])
    approval = { at: time(a.at), byUserId: uuid(a.byUserId) }
  }
  if (typeof r.signerCommonName !== 'string' || typeof r.current !== 'boolean')
    fail()
  return {
    itemId: uuid(r.itemId),
    revisionId: uuid(r.revisionId),
    number: positive(r.number),
    installerIdentifier: text(r.installerIdentifier),
    installerVersion: text(r.installerVersion),
    publisherTeamId: team(r.publisherTeamId),
    signerCommonName: r.signerCommonName,
    packageSha256: digest(r.packageSha256),
    packageSize: positive(r.packageSize),
    admittedAt: time(r.admittedAt),
    admittedByUserId: uuid(r.admittedByUserId),
    approval,
    current: r.current,
  }
}

function parseDefinitions(value: unknown): Definitions {
  const r = exact(value, [
    'admission',
    'source',
    'files',
    'packages',
    'truncated',
  ])
  if (typeof r.truncated !== 'boolean') fail()
  return {
    admission: parseAdmission(r.admission),
    source: text(r.source),
    files: array(r.files, (entry) => {
      const f = exact(entry, ['path', 'size', 'sha256'])
      return {
        path: text(f.path),
        size: positive(f.size),
        sha256: digest(f.sha256),
      }
    }),
    packages: array(r.packages, parseDefinitionsPackage),
    truncated: r.truncated,
  }
}

function parseArchiveSource(
  value: unknown,
): NonNullable<CatalogueRevision['archiveSource']> {
  const r = exact(value, [
    'downloadOrigin',
    'requestedUrlSha256',
    'archiveSha256',
  ])
  const origin = r.downloadOrigin
  // The server stores the wire origin without any path (including a slash),
  // credentials, query or fragment. Check the raw string before URL parsing
  // so URL normalisation cannot hide any of those parts.
  if (
    typeof origin !== 'string' ||
    origin.length > 2048 ||
    /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?/u.exec(origin)?.[0] !== origin ||
    !URL.canParse(origin)
  )
    fail()
  return {
    downloadOrigin: origin,
    requestedUrlSha256: digest(r.requestedUrlSha256),
    archiveSha256: digest(r.archiveSha256),
  }
}

export function parseRevision(value: unknown): CatalogueRevision {
  const r = exact(
    value,
    [
      'id',
      'itemId',
      'number',
      'packageSha256',
      'packageSize',
      'installerVersion',
      'targetVersion',
      'minimumMacOS',
      'minimumMacOSSource',
      'signer',
      'verification',
      'admittedAt',
      'admittedByUserId',
      'approval',
      'active',
      'retiredAt',
      'sourceUrl',
    ],
    ['archiveSource'],
  )
  const signer = exact(r.signer, ['teamId', 'commonName', 'leafSha256'])
  if (r.sourceUrl !== null && !httpsURL(r.sourceUrl)) fail()
  const archived = Object.hasOwn(r, 'archiveSource')
  if (archived && r.sourceUrl !== null) fail()
  const verification = exact(r.verification, [
    'tocChecksum',
    'policyVersion',
    'verifierVersion',
    'verifiedAt',
    'revocation',
    'signingTime',
  ])
  let approval: CatalogueRevision['approval'] = null
  if (r.approval !== null) {
    const a = exact(r.approval, ['at', 'byUserId'])
    approval = { at: time(a.at), byUserId: uuid(a.byUserId) }
  }
  const retiredAt = r.retiredAt === null ? null : time(r.retiredAt)
  if (
    typeof r.active !== 'boolean' ||
    (r.active && (approval === null || retiredAt !== null))
  )
    fail()
  if (typeof signer.commonName !== 'string') fail()
  return {
    id: uuid(r.id),
    itemId: uuid(r.itemId),
    number: positive(r.number),
    packageSha256: digest(r.packageSha256),
    packageSize: positive(r.packageSize),
    ...parseReleaseMinimum(r),
    installerVersion: text(r.installerVersion),
    targetVersion: text(r.targetVersion),
    signer: {
      teamId: team(signer.teamId),
      commonName: signer.commonName,
      leafSha256: digest(signer.leafSha256),
    },
    verification: {
      tocChecksum: one(verification.tocChecksum, [
        'sha1',
        'sha256',
        'sha512',
      ] as const),
      policyVersion: text(verification.policyVersion),
      verifierVersion: text(verification.verifierVersion),
      verifiedAt: time(verification.verifiedAt),
      revocation: one(verification.revocation, ['not-checked'] as const),
      signingTime: one(verification.signingTime, ['not-asserted'] as const),
    },
    admittedAt: time(r.admittedAt),
    admittedByUserId: uuid(r.admittedByUserId),
    approval,
    active: r.active,
    retiredAt,
    sourceUrl: r.sourceUrl as string | null,
    ...(archived ? { archiveSource: parseArchiveSource(r.archiveSource) } : {}),
  }
}

export function parsePresentation(value: unknown): CataloguePresentation {
  const r = exact(value, [], ['description', 'category', 'iconPNG'])
  const field = (key: string, maxBytes: number) => {
    if (!Object.hasOwn(r, key)) return undefined
    const value = r[key]
    if (
      typeof value !== 'string' ||
      value === '' ||
      new TextEncoder().encode(value).length > maxBytes
    )
      fail()
    return value
  }
  const description = field(
    'description',
    presentationLimits.descriptionUTF8Bytes,
  )
  const category = field('category', presentationLimits.categoryUTF8Bytes)
  const iconPNG = field(
    'iconPNG',
    Math.ceil(presentationLimits.iconPNGBytes / 3) * 4,
  )
  if (
    iconPNG !== undefined &&
    (!/^iVBORw0KGgo[A-Za-z0-9+/]*={0,2}$/u.test(iconPNG) ||
      iconPNG.length % 4 !== 0)
  )
    fail()
  return {
    ...(description === undefined ? {} : { description }),
    ...(category === undefined ? {} : { category }),
    ...(iconPNG === undefined ? {} : { iconPNG }),
  }
}

export function parseItemDetail(
  value: unknown,
  id: string,
): CatalogueItemDetail {
  const r = exact(
    value,
    [
      'item',
      'revisions',
      'nextRevisionsBefore',
      'promotions',
      'promotionsTruncated',
    ],
    ['presentation', 'scripts'],
  )
  const item = parseItem(r.item)
  const revisions = array(r.revisions, parseRevision)
  if (
    item.id !== id ||
    revisions.some(
      (revision) =>
        revision.itemId !== id ||
        (revision.active && item.activeRevision?.id !== revision.id) ||
        (revision.retiredAt !== null &&
          item.activeRevision?.id === revision.id),
    ) ||
    revisions.filter((revision) => revision.active).length > 1 ||
    (r.nextRevisionsBefore !== null && positive(r.nextRevisionsBefore) < 1) ||
    typeof r.promotionsTruncated !== 'boolean'
  )
    fail()
  return {
    ...(Object.hasOwn(r, 'presentation')
      ? { presentation: parsePresentation(r.presentation) }
      : {}),
    ...(Object.hasOwn(r, 'scripts')
      ? { scripts: parseItemScripts(r.scripts) }
      : {}),
    item,
    revisions,
    nextRevisionsBefore: r.nextRevisionsBefore as number | null,
    promotions: array(r.promotions, (entry) => {
      const p = exact(entry, [
        'revisionId',
        'previousRevisionId',
        'promotedAt',
        'promotedByUserId',
      ])
      return {
        revisionId: uuid(p.revisionId),
        previousRevisionId:
          p.previousRevisionId === null ? null : uuid(p.previousRevisionId),
        promotedAt: time(p.promotedAt),
        promotedByUserId: uuid(p.promotedByUserId),
      }
    }),
    promotionsTruncated: r.promotionsTruncated,
  }
}

function parseItemScript(value: unknown): ItemScript | null {
  if (value === null) return null
  const r = exact(value, [
    'scriptId',
    'name',
    'approvedRevision',
    'latestRevision',
    'state',
  ])
  const script = {
    scriptId: uuid(r.scriptId),
    name: text(r.name),
    approvedRevision: positive(r.approvedRevision),
    latestRevision: positive(r.latestRevision),
    state: one(r.state, itemScriptStates),
  }
  // An approval stands only while it names the latest revision.
  if (
    script.state !== 'archived' &&
    (script.state === 'approved') !==
      (script.approvedRevision === script.latestRevision)
  )
    fail()
  return script
}

function parseItemScripts(value: unknown): ItemScripts {
  const r = exact(value, ['preInstall', 'postInstall', 'uninstall'])
  return {
    preInstall: parseItemScript(r.preInstall),
    postInstall: parseItemScript(r.postInstall),
    uninstall: parseItemScript(r.uninstall),
  }
}

function holdsScript(
  script: ItemScript | null,
  choice: ItemScriptChoice | null,
): boolean {
  return (
    script?.scriptId === choice?.scriptId &&
    script?.approvedRevision === choice?.revision
  )
}

function whole(value: unknown): number | null {
  if (value === null) return null
  return typeof value === 'number' && Number.isSafeInteger(value)
    ? value
    : fail()
}

function parseScriptStep(value: unknown): ScriptStep {
  const r = exact(value, [
    'id',
    'stage',
    'scriptId',
    'scriptRevision',
    'state',
    'exitCode',
    'queuedAt',
    'endedAt',
    'retryable',
  ])
  const state = one(r.state, scriptStepStates)
  const exitCode = whole(r.exitCode)
  const endedAt = r.endedAt === null ? null : time(r.endedAt)
  // Only a reported exit code of 0 is a pass.
  if (
    typeof r.retryable !== 'boolean' ||
    (state === 'passed') !== (exitCode === 0) ||
    (state === 'waiting' || state === 'sent') !== (endedAt === null)
  )
    return fail()
  return {
    id: uuid(r.id),
    stage: one(r.stage, scriptStages),
    scriptId: uuid(r.scriptId),
    scriptRevision: positive(r.scriptRevision),
    state,
    exitCode,
    queuedAt: time(r.queuedAt),
    endedAt,
    retryable: r.retryable,
  }
}

function optionalText(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}

function parseMacRequest(value: unknown): MacRequest {
  const r = exact(
    value,
    [
      'id',
      'kind',
      'enrolmentId',
      'revisionId',
      'targetVersion',
      'selfService',
      'state',
      'requestedAt',
      'endedAt',
      'scripts',
    ],
    ['deviceName', 'logicalName', 'modelName', 'serialNumber'],
  )
  const state = one(r.state, macRequestStates)
  const endedAt = r.endedAt === null ? null : time(r.endedAt)
  if (
    typeof r.selfService !== 'boolean' ||
    !Array.isArray(r.scripts) ||
    [r.deviceName, r.logicalName, r.modelName, r.serialNumber].some(
      (field) => field !== undefined && !optionalText(field),
    ) ||
    (state === 'waiting' ||
      state === 'waiting-for-script' ||
      state === 'package-sent') !==
      (endedAt === null)
  )
    return fail()
  return {
    id: uuid(r.id),
    kind: one(r.kind, ['install', 'uninstall'] as const),
    enrolmentId: uuid(r.enrolmentId),
    ...('deviceName' in r ? { deviceName: r.deviceName as string | null } : {}),
    ...('logicalName' in r
      ? { logicalName: r.logicalName as string | null }
      : {}),
    ...('modelName' in r ? { modelName: r.modelName as string | null } : {}),
    ...('serialNumber' in r
      ? { serialNumber: r.serialNumber as string | null }
      : {}),
    revisionId: uuid(r.revisionId),
    targetVersion: text(r.targetVersion),
    selfService: r.selfService,
    state,
    requestedAt: time(r.requestedAt),
    endedAt,
    scripts: r.scripts.map(parseScriptStep),
  }
}

function parseScriptStream(value: unknown): ScriptStream {
  const r = exact(value, ['text', 'truncated'])
  if (typeof r.text !== 'string' || typeof r.truncated !== 'boolean')
    return fail()
  return { text: r.text, truncated: r.truncated }
}

function parseScriptOutput(value: unknown): ScriptOutput {
  const r = exact(value, [
    'stepId',
    'outcome',
    'exitCode',
    'signal',
    'startedAt',
    'finishedAt',
    'stdout',
    'stderr',
  ])
  return {
    stepId: uuid(r.stepId),
    outcome: one(r.outcome, scriptOutcomes),
    exitCode: whole(r.exitCode),
    signal: whole(r.signal),
    startedAt: r.startedAt === null ? null : time(r.startedAt),
    finishedAt: r.finishedAt === null ? null : time(r.finishedAt),
    stdout: parseScriptStream(r.stdout),
    stderr: parseScriptStream(r.stderr),
  }
}

export function parseAssignment(value: unknown): CatalogueAssignment {
  const r = exact(
    value,
    [
      'id',
      'itemId',
      'targetKind',
      'targetId',
      'versionPolicy',
      'revisionId',
      'mode',
      'releaseDelayDays',
      'deadlineDays',
      'createdAt',
      'createdByUserId',
      'withdrawnAt',
      'withdrawnByUserId',
    ],
    ['prerequisiteItemId', 'minimumOsVersion', 'ownership'],
  )
  const versionPolicy = one(r.versionPolicy, versionPolicies)
  const revisionId = r.revisionId === null ? null : uuid(r.revisionId)
  const withdrawnAt = r.withdrawnAt === null ? null : time(r.withdrawnAt)
  const withdrawnByUserId =
    r.withdrawnByUserId === null ? null : uuid(r.withdrawnByUserId)
  if (
    (versionPolicy === 'fixed') !== (revisionId !== null) ||
    (withdrawnAt === null) !== (withdrawnByUserId === null)
  )
    fail()
  return {
    id: uuid(r.id),
    itemId: uuid(r.itemId),
    targetKind: one(r.targetKind, assignmentTargetKinds),
    targetId: uuid(r.targetId),
    versionPolicy,
    revisionId,
    mode: one(r.mode, assignmentModes),
    releaseDelayDays: timingDays(r.releaseDelayDays),
    deadlineDays: timingDays(r.deadlineDays),
    ...(r.prerequisiteItemId === undefined
      ? {}
      : { prerequisiteItemId: uuid(r.prerequisiteItemId) }),
    ...(r.minimumOsVersion === undefined
      ? {}
      : { minimumOsVersion: numericVersion(r.minimumOsVersion) }),
    createdAt: time(r.createdAt),
    createdByUserId: uuid(r.createdByUserId),
    withdrawnAt,
    withdrawnByUserId,
    ...(r.ownership === undefined
      ? {}
      : { ownership: parseOwnership(r.ownership) ?? fail() }),
  }
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
    ? value
    : fail()
}

function timingDays(value: unknown): number {
  const days = count(value)
  return days <= updateTimingDays ? days : fail()
}

function numericVersion(value: unknown): string {
  const version = text(value)
  return /^[0-9]+(?:\.[0-9]+)*$/.test(version) ? version : fail()
}

function parsePrerequisite(value: unknown): PrerequisiteWait {
  const header = exact(
    value,
    ['reason'],
    ['itemId', 'minimumOsVersion', 'observedOsVersion', 'observedAt'],
  )
  switch (header.reason) {
    case 'app-not-installed':
    case 'app-script-unfinished': {
      const app = exact(value, ['reason', 'itemId', 'observedAt'])
      return {
        reason: header.reason,
        itemId: uuid(app.itemId),
        observedAt: time(app.observedAt),
      }
    }
    case 'app-inventory-unavailable': {
      const app = exact(value, ['reason', 'itemId'], ['observedAt'])
      return {
        reason: header.reason,
        itemId: uuid(app.itemId),
        ...(app.observedAt === undefined
          ? {}
          : { observedAt: time(app.observedAt) }),
      }
    }
    case 'os-inventory-unavailable': {
      const os = exact(value, ['reason', 'minimumOsVersion'])
      return {
        reason: header.reason,
        minimumOsVersion: numericVersion(os.minimumOsVersion),
      }
    }
    case 'os-below-minimum': {
      const os = exact(value, [
        'reason',
        'minimumOsVersion',
        'observedOsVersion',
        'observedAt',
      ])
      return {
        reason: header.reason,
        minimumOsVersion: numericVersion(os.minimumOsVersion),
        observedOsVersion: numericVersion(os.observedOsVersion),
        observedAt: time(os.observedAt),
      }
    }
    default:
      return fail()
  }
}

function parseAppReporting(value: unknown): AppReportingEvidence {
  const r = exact(
    value,
    ['result', 'installedInventory'],
    ['kind', 'fact', 'sampledAt', 'observedAt'],
  )
  const inventory = exact(r.installedInventory, [
    'state',
    'version',
    'observedAt',
  ])
  const installedInventory = {
    state: one(inventory.state, ['reported', 'absent', 'unknown'] as const),
    version: inventory.version === null ? null : text(inventory.version),
    observedAt:
      inventory.observedAt === null ? null : time(inventory.observedAt),
  }
  if (
    (installedInventory.state === 'reported') !==
    (installedInventory.version !== null)
  )
    fail()
  const kind = r.kind === undefined ? undefined : one(r.kind, appReportKinds)
  if (one(r.result, ['observed', 'unknown'] as const) === 'unknown') {
    if (
      r.fact !== undefined ||
      r.sampledAt !== undefined ||
      r.observedAt !== undefined
    )
      fail()
    return { result: 'unknown', installedInventory }
  }
  if (kind === undefined) fail()
  return {
    result: 'observed',
    kind,
    fact:
      kind === 'pending-app'
        ? one(r.fact, pendingAppFacts)
        : one(r.fact, patcherProgressFacts),
    sampledAt: time(r.sampledAt),
    observedAt: time(r.observedAt),
    installedInventory,
  }
}

function parseTargetStatus(value: unknown): CatalogueTargetStatus {
  const r = exact(
    value,
    [
      'enrolmentId',
      'assignmentIds',
      'desired',
      'state',
      'verifiedBy',
      'ineligibleReason',
      'observation',
      'latestAttempt',
      'desiredAttempts',
      'retryable',
    ],
    [
      'prerequisite',
      'releaseReadyAt',
      'deadlineAt',
      'overdue',
      'appReporting',
      'scripts',
    ],
  )
  let desired: CatalogueTargetStatus['desired'] = null
  if (r.desired !== null) {
    const d = exact(r.desired, [
      'revisionId',
      'revisionNumber',
      'targetVersion',
    ])
    desired = {
      revisionId: uuid(d.revisionId),
      revisionNumber: positive(d.revisionNumber),
      targetVersion: text(d.targetVersion),
    }
  }
  const o = exact(r.observation, ['state', 'version', 'observedAt'])
  const observation = {
    state: one(o.state, ['reported', 'absent', 'unknown'] as const),
    version: o.version === null ? null : text(o.version),
    observedAt: o.observedAt === null ? null : time(o.observedAt),
  }
  let latestAttempt: CatalogueAttempt | null = null
  if (r.latestAttempt !== null) {
    const a = exact(
      r.latestAttempt,
      [
        'number',
        'reason',
        'revisionId',
        'queuedAt',
        'outcome',
        'failureReason',
        'delivery',
      ],
      ['dispatchedAt', 'dispatchReason'],
    )
    if (a.dispatchReason !== undefined && a.dispatchedAt === undefined) fail()
    latestAttempt = {
      number: positive(a.number),
      reason: one(a.reason, ['install', 'update', 'retry'] as const),
      revisionId: uuid(a.revisionId),
      queuedAt: time(a.queuedAt),
      ...(a.dispatchedAt === undefined
        ? {}
        : { dispatchedAt: time(a.dispatchedAt) }),
      ...(a.dispatchReason === undefined
        ? {}
        : {
            dispatchReason: one(a.dispatchReason, [
              'deadline-reached',
              'app-not-running',
            ] as const),
          }),
      outcome: one(a.outcome, attemptOutcomes),
      failureReason: a.failureReason === null ? null : text(a.failureReason),
      delivery: parsePackageDeliveryStatus(a.delivery),
    }
  }
  const state = one(r.state, assignmentStates)
  const prerequisite =
    r.prerequisite === undefined ? undefined : parsePrerequisite(r.prerequisite)
  const verifiedBy =
    r.verifiedBy === null
      ? null
      : one(r.verifiedBy, ['delivery', 'inventory'] as const)
  const ineligibleReason =
    r.ineligibleReason === null
      ? null
      : one(r.ineligibleReason, ineligibleReasons)
  // The facts must agree with the state: only verified carries verifiedBy,
  // ineligible carries its reason, and an acknowledged state is never
  // backed by a verified delivery.
  if (
    typeof r.retryable !== 'boolean' ||
    (r.overdue !== undefined && typeof r.overdue !== 'boolean') ||
    (r.overdue === true && r.deadlineAt === undefined) ||
    (r.retryable &&
      (latestAttempt === null ||
        latestAttempt.revisionId !== desired?.revisionId)) ||
    (state === 'verified') !== (verifiedBy !== null) ||
    (state === 'waiting-for-prerequisite') !== (prerequisite !== undefined) ||
    (state === 'ineligible' && ineligibleReason === null) ||
    (observation.state === 'reported') !== (observation.version !== null) ||
    ((state === 'queued' || state === 'acknowledged') &&
      latestAttempt?.outcome !== 'in-progress') ||
    (state === 'acknowledged' &&
      latestAttempt?.delivery.acknowledgement.state !== 'acknowledged')
  )
    fail()
  return {
    enrolmentId: uuid(r.enrolmentId),
    assignmentIds: array(r.assignmentIds, uuid),
    desired,
    state,
    verifiedBy,
    ineligibleReason,
    ...(prerequisite === undefined ? {} : { prerequisite }),
    ...(r.appReporting === undefined
      ? {}
      : { appReporting: parseAppReporting(r.appReporting) }),
    ...(r.scripts === undefined
      ? {}
      : { scripts: array(r.scripts, parseScriptStep) }),
    ...(r.releaseReadyAt === undefined
      ? {}
      : { releaseReadyAt: time(r.releaseReadyAt) }),
    ...(r.deadlineAt === undefined ? {} : { deadlineAt: time(r.deadlineAt) }),
    ...(r.overdue === undefined ? {} : { overdue: r.overdue }),
    observation,
    latestAttempt,
    desiredAttempts: count(r.desiredAttempts),
    retryable: r.retryable,
  }
}

export function parseAssignmentStatus(
  value: unknown,
  item: string,
): CatalogueAssignmentStatus {
  const r = exact(value, ['itemId', 'delivery', 'targets', 'nextAfter'])
  if (r.itemId !== item) fail()
  return {
    itemId: item,
    delivery: one(r.delivery, ['available', 'unavailable'] as const),
    targets: array(r.targets, parseTargetStatus),
    nextAfter: r.nextAfter === null ? null : uuid(r.nextAfter),
  }
}

export function parseReconcileResult(
  value: unknown,
  item: string,
): CatalogueReconcileResult {
  const r = exact(value, [
    'itemId',
    'delivery',
    'targets',
    'nextAfter',
    'queued',
    'inventoryRequested',
    'failures',
  ])
  const status = parseAssignmentStatus(
    {
      itemId: r.itemId,
      delivery: r.delivery,
      targets: r.targets,
      nextAfter: r.nextAfter,
    },
    item,
  )
  return {
    ...status,
    queued: count(r.queued),
    inventoryRequested: count(r.inventoryRequested),
    failures: array(r.failures, (entry) => {
      const f = exact(entry, ['enrolmentId', 'code'])
      if (f.code !== 'reconcile-failed')
        throw new Error('unknown reconcile failure code')
      return {
        enrolmentId: uuid(f.enrolmentId),
        code: 'reconcile-failed' as const,
      }
    }),
  }
}
