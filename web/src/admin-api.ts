import { parseSkippedTargets, type SkippedTarget } from './lib/skipped-targets.ts'
import { isAgentPackageStatus, type AgentPackageStatus } from './features/fleet/agent-package-status.ts'

import { ConsoleAPIError } from './lib/console-api-error.ts'

import { isDeclarationFocusKey, isDeclarationIdentifier, isDeclarationObservedAt } from './lib/ddm-declaration-evidence.ts'

import { consolePollHeaders, type ConsoleReadOptions } from './lib/console-poll.ts'

import { reportUnauthenticated } from './lib/session-signal.ts'

import { parseLeftOut, type LeftOutMac } from './lib/left-out-macs.ts'

export { commandAnalytics, commandAnalyticsExport } from './admin-api-command-analytics.ts'

import { parseGroupSettingOverlaps, parseMDMConfiguration, type GroupSettingOverlaps, type MDMConfigurationData } from './features/mdm-configuration/parser.ts'

import { isCorrelationAuthor, type CorrelationAuthor } from './features/mdm-package-catalogue/correlation-author.ts'

import { parseFleetTrendRead, type FleetTrendRead } from './features/dashboard/fleet-trends-api.ts'
import ubuntuLimits from '../../api/device-facts-v5-limits.v1.json' with { type: 'json' }

export type DeviceAuthorityStatus = 'active' | 'revoked'
export type DeviceLiveness = 'current' | 'stale' | 'never-seen'
export type DevicePlatform = 'macos' | 'linux'
export type EndpointUpdateVariant = 'test' | 'production'

export interface LivenessEvaluation {
  readonly policyRevision: number
  readonly evaluatedAt: string
  readonly staleCutoff: string
}

export interface DeviceNames {
  readonly deviceName?: string | null
  readonly logicalName?: string | null
  readonly modelName?: string | null
}

export interface DeviceSummary extends DeviceNames {
  readonly id: string
  readonly name: string
  readonly placement: string | null
  readonly platform: DevicePlatform
  readonly authorityStatus: DeviceAuthorityStatus
  readonly liveness: DeviceLiveness | null
  readonly lastSeenAt: string
  readonly createdAt: string
  readonly revokedAt: string | null
  readonly retiredAt: string | null
  readonly retiredByOwnerUserId: string | null
  readonly enrollmentApprovalSource: 'interactive' | 'preauthorized'
  readonly approvingOwnerUserId: string | null
  readonly approvingOwnerDisplayName?: string | null
  readonly assignedUser?: string
  readonly assetTag?: string
  readonly department?: string
  readonly location?: string
  readonly sourceVersions: DeviceSourceVersions | null
  readonly runtimeSurfaceStatus: RuntimeSurfaceStatus | null
  readonly linuxFormulaExecutor?: boolean
  readonly scriptReadiness?: ScriptReadiness | null
  readonly endpointUpdateVariant: EndpointUpdateVariant
  readonly updateRing?: 'canary' | 'early' | 'broad'
  readonly livenessEvaluation?: LivenessEvaluation
  readonly checkInHours?: string
  readonly postureChanges?: readonly FleetPostureChange[]
  readonly disk?: { readonly freeBytes: number; readonly collectedAt: string }
  readonly scopedPolicyPublications?: readonly string[]
  readonly facts: DeviceFactsSummary | null
	readonly ddmFacts: { readonly enrolmentId: string; readonly deviceFacts: MDMTypedDeviceFacts } | null
	readonly mdmEnrolment: { readonly status: 'enrolled' | 'inactive' | 'ambiguous'; readonly supervised: boolean | null; readonly enrolmentId?: string; readonly inactivity?: MDMInactivity } | null
}

/** Whether a Mac can run scripts, from what its script runner last recorded. */
export interface ScriptReadiness {
  readonly state: 'agent-update-needed' | 'ready' | 'server-address-missing' | 'server-not-trusted' | 'identity-unavailable'
  readonly reportedAt: string | null
  readonly runnerVersion: string | null
  readonly waitingForRoom: number
  readonly waitingForUser: number
  readonly clockBehind: boolean
  readonly droppedResults: number
  readonly lastRefusal: ScriptWorkRefusal | null
  /** Why the server signs no scripts for this Mac, whatever its state. */
  readonly signingHold: 'key-unknown' | 'key-retired' | 'key-lost' | null
}

export type ScriptWorkRefusal = (typeof scriptWorkRefusals)[number]
const scriptWorkRefusals = ['malformed', 'signature-invalid', 'wrong-server', 'wrong-device', 'issued-in-future', 'expired', 'older-than-accepted', 'file-unsafe', 'state-version-unknown'] as const
const scriptRunnerStates: readonly unknown[] = ['ready', 'server-address-missing', 'server-not-trusted', 'identity-unavailable']

export interface DeviceFactsSummary {
	readonly observationId: string
	readonly collectedAt: string
	readonly acceptedAt: string
	readonly status: 'current' | 'stale'
	readonly osVersion: string
	readonly osBuild: string
	readonly modelIdentifier: string | null
	readonly marketingName: string | null
	readonly architecture: 'arm64' | 'x86_64'
	readonly serialNumber: string | null
	// Present on a Linux summary only; its osBuild is empty.
	readonly distributionId?: string | null
}

export interface DeviceSourceVersions {
  readonly agentVersion: string
  readonly homebrewVersion: string
  readonly workbrewVersion: string | null
}

export interface DeviceFacts {
  readonly deviceId: string
  readonly observationId: string
  readonly collectedAt: string
  readonly acceptedAt: string
  readonly facts: MacDeviceFactsRecord | LinuxDeviceFactsRecord
}

export type MacDeviceFactsRecord = DeviceFactsRecordV1 | DeviceFactsRecordV2 | MacOSDeviceFactsRecordV3 | MacOSDeviceFactsRecordV4
export type LinuxDeviceFactsRecord = LinuxDeviceFactsRecordV3 | LinuxDeviceFactsRecordV5

export interface LinuxDeviceFactsRecordV3 {
  readonly hashRevision: 'brewmdm.device-facts/v3'
  readonly platform: 'linux'
  readonly collectedAt: string
  readonly operatingSystem: { readonly name: 'Linux'; readonly distributionId: string | null; readonly version: string | null; readonly kernelRelease: string }
  // The protocol refuses a marketing name or a serial number on Linux.
  readonly hardware: Omit<DeviceFactsCommon['hardware'], 'marketingName' | 'serialNumber'> & { readonly marketingName: null; readonly serialNumber: null }
  readonly runtime: DeviceFactsCommon['runtime']
  readonly security: {
    readonly uefiSecureBoot: 'enabled' | 'disabled' | 'not-uefi' | 'unknown'
    readonly kernelLockdown: 'none' | 'integrity' | 'confidentiality' | 'unknown'
    readonly selinux: 'enforcing' | 'permissive' | 'not-active' | 'unknown'
    readonly appArmor: 'enabled' | 'not-active' | 'unknown'
    readonly rootVolumeEncryption: 'dm-crypt' | 'none' | 'unknown'
  }
}

export interface LinuxDeviceFactsRecordV5 extends Omit<LinuxDeviceFactsRecordV3, 'hashRevision'> {
  readonly hashRevision: 'brewmdm.device-facts/v5'
  readonly ubuntuSecurityUpdates: UbuntuSecurityUpdates
}

export type UbuntuSecurityUpdates =
  | { readonly state: 'stale' | 'unavailable' }
  | {
      readonly state: 'complete'
      readonly observedAt: string
      readonly indexExpiresAt: string
      readonly updates: readonly UbuntuPackageUpdate[]
    }

export interface UbuntuPackageUpdate {
  readonly name: string
  readonly architecture: string
  readonly installed: string
  readonly candidate: string
  readonly eligibility: 'eligible' | 'held' | 'blocked'
}

// On a Mac, where supported, an omitted Homebrew prefix observation pair means it
// was not collected.
export interface DeviceFactsRecordV1 extends DeviceFactsCommon {
  readonly hashRevision: 'brewmdm.device-facts/v1'
}
export interface DeviceFactsRecordV2 extends DeviceFactsCommon {
  readonly hashRevision: 'brewmdm.device-facts/v2'
  readonly homebrewPrefixObservations?: DeviceHomebrewPrefixObservations
}
export interface MacOSDeviceFactsRecordV3 extends DeviceFactsCommon {
  readonly hashRevision: 'brewmdm.device-facts/v3'
  readonly platform: 'macos'
  readonly homebrewPrefixObservations?: DeviceHomebrewPrefixObservations
}
export interface MacOSDeviceFactsRecordV4 extends DeviceFactsCommon {
  readonly hashRevision: 'brewmdm.device-facts/v4'
  readonly platform: 'macos'
  readonly homebrewPrefixObservations?: DeviceHomebrewPrefixObservations
  readonly commandLineTools: DeviceCommandLineToolsObservation
}

type DeviceCommandLineToolsObservation =
  | { readonly state: 'installed'; readonly version: string | null; readonly path: typeof commandLineToolsPath }
  | { readonly state: 'not-installed' | 'incomplete' | 'undetermined'; readonly version: null; readonly path: null }

export type DeviceHomebrewPrefixObservationState = 'present' | 'absent' | 'undetermined'
export interface DeviceHomebrewPrefixObservations {
  readonly optHomebrew: DeviceHomebrewPrefixObservationState
  readonly usrLocal: DeviceHomebrewPrefixObservationState
}
export interface DeviceFactsCommon {
    readonly collectedAt: string
    readonly operatingSystem: { readonly name: 'macOS'; readonly version: string; readonly build: string }
    readonly hardware: {
      readonly modelIdentifier: string | null; readonly marketingName: string | null
      readonly architecture: 'arm64' | 'x86_64'; readonly chip: string | null
      readonly physicalMemoryBytes: number | null; readonly storageCapacityBytes: number | null
      readonly storageFreeBytes: number | null; readonly serialNumber: string | null
    }
    readonly runtime: { readonly uptimeSeconds: number | null; readonly lastBootAt: string | null; readonly locale: string | null; readonly timeZone: string | null }
    readonly security: {
      readonly systemIntegrityProtectionEnabled: boolean | null; readonly fileVaultEnabled: boolean | null
      readonly gatekeeperEnabled: boolean | null; readonly firewallEnabled: boolean | null
      readonly secureBoot: 'full' | 'medium' | 'none' | null; readonly xprotectVersion: string | null
      readonly daemonPrivacyGrants?: DeviceDaemonPrivacyGrants
    }
    readonly configurationProfiles?: readonly DeviceConfigurationProfile[]
}

export interface DeviceDaemonPrivacyGrants {
  readonly fullDiskAccess: 'granted' | 'denied' | 'undetermined'
  readonly appManagement: 'granted' | 'denied' | 'undetermined'
}

export interface DeviceConfigurationProfile {
  readonly identifier: string
  readonly uuid: string
  readonly displayName: string | null
  readonly organization: string | null
  readonly installedAt: string | null
  readonly scope: 'device' | 'user'
}

export type MDMEnrolmentAPNS =
  | { readonly lastOutcome: null; readonly lastOutcomeAt: null; readonly contactAfterAcceptance: null }
  | { readonly lastOutcome: 'accepted'; readonly lastOutcomeAt: string; readonly contactAfterAcceptance: boolean }
  | { readonly lastOutcome: 'rejected' | 'certificate_alarm'; readonly lastOutcomeAt: string; readonly contactAfterAcceptance: null }

// The platform discriminator pair the server derives from the hardware.
export const mdmPlatformFamilies = {
  macos: ['Mac'],
  ios: ['iPhone', 'iPad'],
  tvos: ['Apple TV'],
  watchos: ['Apple Watch'],
  visionos: ['Apple Vision'],
} as const
export type MDMPlatform = keyof typeof mdmPlatformFamilies
export type MDMModelFamily = (typeof mdmPlatformFamilies)[MDMPlatform][number]

export interface MDMInactivity {
  readonly lastSeenAt: string
  readonly hiddenByDefault: boolean
}

export interface MDMFleetEnrolment extends DeviceNames {
  readonly assignedUser?: string
  readonly assetTag?: string
  readonly department?: string
  readonly location?: string
  readonly inactivity?: MDMInactivity
  readonly enrolmentId: string
  readonly platform: MDMPlatform | null
  readonly modelFamily: MDMModelFamily | null
  readonly osVersion: string | null
  readonly state: 'active' | 'disabled' | 'checked-out' | 'retired'
  readonly correlation:
    'pending' | 'uncorrelated' | 'conflict' | 'high' | 'verified' | 'not-applicable'
  // The later of the last Authenticate or TokenUpdate and the last committed command connect.
  readonly lastSeenAt: string
  readonly createdAt: string
  readonly apns: MDMEnrolmentAPNS
  readonly enrolmentType:
    'device' | 'user' | 'shared-ipad' | 'user-enrollment-device' | 'user-enrollment'
  // null means the device never reported supervision; it is not the same as false.
  readonly supervised: boolean | null
  readonly ade: boolean
  readonly bootstrapEscrow: 'present' | 'absent' | 'not-applicable'
  // The serial number the device reported when it enrolled; null when it
  // reported none, always for a User Enrollment device.
  readonly serialNumber: string | null
  readonly inventorySearch?: readonly string[]
}
// The list's closed state filter: each state an enrolment reports, or all.
export type MDMFleetEnrolmentListState = MDMFleetEnrolment['state'] | 'all'
export interface MDMFleetEnrolmentListQuery {
  readonly cursor?: string
  readonly search?: string
  // Absent and 'active' ask for the default list and send no parameter.
  readonly state?: MDMFleetEnrolmentListState
}
export interface MDMFleetEnrolmentPage {
  readonly enrolments: readonly MDMFleetEnrolment[]
  readonly nextCursor: string | null
}

export type MDMDeclarationDriftVerdict =
  | 'in-sync'
  | 'drifting'
  | 'unreported'
  | 'not-targeted'

export interface MDMDeclarationDriftItem {
  readonly enrolmentId: string
  readonly channel: 'device' | 'user'
  readonly verdict: MDMDeclarationDriftVerdict
  readonly assignedCount: number
  readonly lastReportAt: string | null
}

export interface MDMDeclarationDriftPage {
  readonly readAt: string
  readonly items: readonly MDMDeclarationDriftItem[]
  readonly nextCursor: string | null
}

export interface MDMEnrolmentRebindRefusal {
  readonly subjectKind: 'enrolment' | 'device-channel'
  readonly subjectId: string
  readonly enrolmentId: string | null
  readonly reason: 'foreign-lineage-held-channel' | 'approval-required'
  readonly requestId?: string
  readonly expiresAt?: string
  readonly approvalState?: 'pending' | 'approved'
  readonly lastRefusedAt: string
  readonly channelHold: MDMFleetChannelHold | null
}
export interface MDMEnrolmentRebindRefusalPage {
  readonly refusals: readonly MDMEnrolmentRebindRefusal[]
  // A scan page may be empty with continuation; null alone ends the scan.
  readonly nextCursor: string | null
}
const mdmInventoryQueryTypes = ['DeviceInformation', 'SecurityInfo', 'ProfileList', 'CertificateList', 'InstalledApplicationList', 'UserList'] as const
export type MDMInventoryQueryType = (typeof mdmInventoryQueryTypes)[number]

const mdmRemoveManagementStatuses = ['not-requested', 'queued', 'sent', 'awaiting-check-out', 'checked-out', 'released', 'unconfirmed'] as const
export interface MDMRemoveManagementState {
  readonly status: (typeof mdmRemoveManagementStatuses)[number]
  readonly reason: string | null
  readonly observedAt: string | null
  readonly releaseUsable: boolean
}

const mdmEnrolmentHistoryKinds = ['released', 'retired', 'reinstated', 'profile-replaced', 'checked-out'] as const

export interface SharedIpadRosterUser {
  readonly userName: string
  readonly isLoggedIn?: boolean
  readonly hasDataToSync?: boolean
  readonly dataQuotaBytes?: string
  readonly dataUsedBytes?: string
}

export type SharedIpadRoster =
  | { readonly observedAt: null; readonly users: null }
  | { readonly observedAt: string; readonly users: readonly SharedIpadRosterUser[] }

export interface MDMReturnWiFiProfile {
  readonly id: string
  readonly name: string
}

export interface MDMFleetEnrolmentDetail {
  readonly checkInWarning?: 'certificate' | 'request'
  readonly enrolment: MDMFleetEnrolment
  readonly enrolmentHistory?: readonly {
    readonly kind: (typeof mdmEnrolmentHistoryKinds)[number]
    readonly at: string
  }[]
  readonly enrolmentHistoryTruncated?: true
  readonly inventory: {
    readonly status: 'observed' | 'unavailable'
    readonly items: readonly {
      readonly name: string
      readonly kind: 'string' | 'boolean' | 'gigabytes' | 'subscriptions' | 'number' | 'date'
      readonly state: 'reported' | 'invalid'
      readonly value: string | boolean | number | { readonly schemaVersion: 1; readonly state: 'reported' | 'invalid'; readonly items: readonly Readonly<Record<string, string | boolean>>[] | null }
      readonly observedAt: string
    }[]
  }
  readonly inventoryAnswers?: Readonly<Partial<Record<MDMInventoryQueryType, string | null>>>
  readonly sharedIpadRoster?: SharedIpadRoster
  readonly declarativeStatus: 'observed' | 'unavailable'
  readonly declarativeChannel?: MDMDeclarativeChannel
  readonly deviceFacts: MDMTypedDeviceFacts
  readonly statusFacts?: readonly MDMDeclarativeFact[]
  readonly actions: readonly {
    readonly action:
      | 'inventory'
      | 'declarative-sync'
      | 'restart'
      | 'shutdown'
      | 'lock'
      | 'erase'
      | 'clear-passcode'
      | 'return-to-service'
    readonly available: boolean
    readonly reason: string | null
    readonly wifiProfiles?: readonly MDMReturnWiFiProfile[]
    readonly profileWifiProfiles?: readonly MDMReturnWiFiProfile[]
  }[]
  readonly lostMode: MDMFleetLostMode | null
  readonly removeManagement?: MDMRemoveManagementState
  // The iPhone and iPad Settings actions, or only DeviceName on Mac;
  // null unless the route is composed and the user is an Owner.
  readonly settingsCommands: MDMFleetSettingsCommands | null
  readonly intendedDeviceName?: string
  readonly identity?: {
    readonly expiresAt: string
    readonly state: 'current' | 'due' | 'pending' | 'failed' | 'expired' | 'unavailable'
    readonly acmeReplacementRevision?: string
    /** The CA that signed the identity; an external one may since have been retired. */
    readonly issuer?:
      | { readonly kind: 'built-in' }
      | { readonly kind: 'external'; readonly id: string; readonly name: string }
  }
  // Whether the device channel refuses a profile from another lineage, as the
  // check-in guard enforces it; null only for a retired enrolment.
  readonly channelHold: MDMFleetChannelHold | null
  // True for a personally owned device enrolled with User Enrollment.
  readonly personallyOwned: boolean
  // The management app's last call and the version it named, once signed in.
  readonly managementApp?: {
    readonly appVersion: string | null
    readonly lastSeenAt: string
  }
  readonly enrolledBy?: {
    readonly provider: string
    readonly subjectId: string
    readonly userName: string | null
    readonly signedInAt: string
  }
  // Present only for an enrolment that arrived by Apple's managed migration.
  // A null outcome is a device still held in Setup Assistant.
  readonly managedMigration?: {
    readonly movedAt: string
    readonly releaseOutcome: 'ready' | 'incomplete' | null
    readonly releasedAt: string | null
  }
  // What the mdm.ade.activationLock setting did while this iPhone or iPad
  // waited in Setup Assistant; absent when it did not apply. It is never the
  // device's current lock state.
  readonly activationLockAtEnrolment?: MDMActivationLockAtEnrolment
  // What became of the mdm.ade.defaultTimeZone setting for this enrolment;
  // absent when none was sent. It is never the zone the device uses now.
  readonly timeZoneAtEnrolment?: MDMTimeZoneAtEnrolment
  // The last acknowledged InstalledApplicationList reply of an iPhone or iPad;
  // null for any other platform.
  readonly installedApplications: MDMInstalledApplications | null
  readonly agentPackages?: readonly AgentPackageStatus[]
  readonly agentPackagesTruncated?: true
  // Every certificate the device reported (CertificateList and the declarative
  // certificate status), soonest expiry first, with its expiry state.
  readonly certificates: MDMDeviceCertificates
  // The FileVault recovery key reveal locator. Absent unless the server
  // composed the reveal routes (never in production) and this browser session
  // holds device-secrets.reveal on the channel's current Mac enrolment. It is
  // never authority and never depends on escrow state.
  readonly fileVaultReveal?: MDMFileVaultRevealLocator
}
export interface MDMFleetEnrolmentEligibility {
  readonly enrolment: MDMFleetEnrolment
  readonly actions: MDMFleetEnrolmentDetail['actions']
  readonly lostMode: MDMFleetEnrolmentDetail['lostMode']
  readonly verifiedAgentDeviceId?: string
}
export interface MDMFileVaultRevealLocator {
  readonly deviceChannelId: string
  readonly agentRevealApprovalAvailable?: boolean
}

export interface MDMFileVaultAgentRevealReview {
  readonly reviewId: string
  readonly credentialId: string
  readonly credentialName: string
  readonly enrolmentId: string
  readonly deviceChannelId: string
  readonly reasonCode: MDMSecretRevealReasonCode
  readonly prkGeneration: number
  readonly escrowedAt: string
  readonly lastConfirmedAt: string
  readonly expiresAt: string
}

export interface MDMFileVaultAgentRevealApproval {
  readonly approvalId: string
  readonly expiresAt: string
}
export type MDMCertificateExpiry = 'expired' | 'expiring' | 'valid' | 'unknown'
export interface MDMDeviceCertificates {
  readonly status: 'observed' | 'unavailable'
  readonly expiryWarningSeconds: number
  readonly evaluatedAt: string | null
  // The list may be incomplete: the device reported more than is kept.
  readonly truncated: boolean
  readonly items: readonly MDMDeviceCertificate[]
}
// state unreadable: the DER the device sent could not be parsed, so only the
// common name, isIdentity and the fingerprint of the bytes sent are known.
export interface MDMDeviceCertificate {
  readonly source: 'certificate-list' | 'declarative'
  readonly identifier: string
  readonly state: 'parsed' | 'unreadable'
  readonly commonName: string | null
  readonly subject: string | null
  readonly issuer: string | null
  readonly serialNumber: string | null
  readonly notBefore: string | null
  readonly notAfter: string | null
  readonly isIdentity: boolean | null
  readonly sha256: string | null
  readonly declarationIdentifier: string | null
  readonly expiry: MDMCertificateExpiry
  readonly observedAt: string
}
export interface MDMInstalledApplications {
  readonly status: 'observed' | 'invalid' | 'unavailable'
  readonly observedAt: string | null
  readonly observedCount: number
  readonly items: readonly MDMInstalledApplication[]
}
// Keys are the generated Apple InstalledApplicationListItem response keys.
export type MDMInstalledApplication = { readonly Identifier: string } & Readonly<Record<string, string | number | boolean>>
export type MDMFleetChannelHold =
  | { readonly state: 'open' | 'held'; readonly heldUntil: null }
  | { readonly state: 'awaiting-token-update'; readonly heldUntil: string }

export type MDMDestructiveCommand = 'DeviceLock' | 'EraseDevice' | 'ClearPasscode'
export type MDMReturnMode = 'ade' | 'profile'

// The closed destructive request. pin is the operator-chosen six-digit Mac Lock
// PIN; it is sent once and never stored, cached or shown again by the console.
export type MDMDestructiveRequest = {
  readonly confirmation: string
  readonly confirmationSerial: string
} & (
  | {
      readonly command: MDMDestructiveCommand
      readonly message?: string
      readonly phoneNumber?: string
      readonly pin?: string
      readonly preserveDataPlan?: boolean
      readonly disallowProximitySetup?: boolean
      readonly returnToService?: never
    }
  | {
      readonly command: 'EraseDevice'
      readonly returnToService: { readonly mode: MDMReturnMode; readonly wifiProfileId: string }
      readonly message?: never
      readonly phoneNumber?: never
      readonly pin?: never
      readonly preserveDataPlan?: never
      readonly disallowProximitySetup?: never
    }
)

export type MDMLostModeAction =
  | 'enable-lost-mode'
  | 'play-lost-mode-sound'
  | 'request-location'
  | 'disable-lost-mode'
  | 'read-location'

export interface MDMFleetLostMode {
  readonly actions: readonly {
    readonly action: MDMLostModeAction
    readonly available: boolean
    readonly reason: string | null
  }[]
  readonly parked: readonly {
    readonly commandUuid: string
    readonly command: string
    readonly parkedAt: string
  }[]
}

export type MDMSettingsCommandAction =
  | 'device-name'
  | 'time-zone'
  | 'wallpaper'
  | 'data-roaming'
  | 'personal-hotspot'
  | 'bluetooth'
  | 'app-analytics'
  | 'diagnostic-submission'
  | 'refresh-cellular-plans'
  | 'clear-restrictions-password'
  | 'shared-device-configuration'
  | 'log-out-user'
  | 'delete-user'

// Apple's SharedDeviceConfiguration settings for a Shared iPad. Each key is
// optional and only the keys set are sent.
export interface MDMSharedDeviceSettings {
  readonly quotaSizeMegabytes?: number
  readonly residentUsers?: number
  readonly userSessionTimeoutSeconds?: number
  readonly temporarySessionTimeoutSeconds?: number
  readonly temporarySessionOnly?: boolean
  readonly authenticatedTemporarySession?: {
    readonly enabled: boolean
    readonly useManagedAccountPasswordAsDevicePasscode?: boolean
  }
  readonly managedAppleAccountDomains?: readonly string[]
  readonly onlineAuthenticationGracePeriodDays?: number
  readonly skipLanguageAndLocaleSetup?: boolean
  readonly passcodeLockGracePeriodSeconds?: number
  readonly autoLockTimeSeconds?: number
}

export interface MDMFleetSettingsCommands {
  readonly actions: readonly {
    readonly action: MDMSettingsCommandAction
    readonly available: boolean
    readonly reason: string | null
  }[]
}

// The closed request union of POST /settings-commands. image is the standard
// base64 of a PNG or JPEG; confirmation is 'CLEAR RESTRICTIONS PASSWORD <id>'.
export type MDMSettingsCommandRequest =
  | { readonly command: 'Settings'; readonly item: 'DataRoaming' | 'PersonalHotspot' | 'Bluetooth' | 'AppAnalytics' | 'DiagnosticSubmission'; readonly enabled: boolean }
  | { readonly command: 'Settings'; readonly item: 'DeviceName'; readonly deviceName: string; readonly expectedDeviceId?: string }
  | { readonly command: 'Settings'; readonly item: 'TimeZone'; readonly timeZone: string }
  | { readonly command: 'Settings'; readonly item: 'Wallpaper'; readonly image: string; readonly screen: 'lock' | 'home' | 'both' }
  | { readonly command: 'RefreshCellularPlans'; readonly esimServerUrl: string }
  | { readonly command: 'ClearRestrictionsPassword'; readonly confirmation: string }
  | { readonly command: 'Settings'; readonly item: 'SharedDeviceConfiguration'; readonly sharedDevice: MDMSharedDeviceSettings }
  | { readonly command: 'LogOutUser' }
  | { readonly command: 'DeleteUser'; readonly userName: string; readonly forceDeletion: boolean }
  | { readonly command: 'DeleteUser'; readonly deleteAllUsers: true; readonly forceDeletion: boolean }

export type MDMLostModeCommand =
  | 'EnableLostMode'
  | 'PlayLostModeSound'
  | 'DeviceLocation'
  | 'DisableLostMode'

export interface MDMLostModeRequest {
  readonly command: MDMLostModeCommand
  readonly message?: string
  readonly phoneNumber?: string
  readonly footnote?: string
}

export interface MDMLocation {
  readonly latitude: number
  readonly longitude: number
  readonly horizontalAccuracy: number | null
  readonly verticalAccuracy: number | null
  readonly altitude: number | null
  readonly speed: number | null
  readonly course: number | null
  readonly reportedAt: string | null
  readonly receivedAt: string
  readonly retainedUntil: string
}

// Value-free Activation Lock state for one enrolment's device. It never
// carries the bypass code.
export type MDMActivationLockCustody =
  | 'not-watched'
  | 'pending'
  | 'escrowed'
  | 'missed'
  | 'missed-baseline'
  | 'exhausted'
export const mdmActivationLockAtEnrolmentOutcomes = [
  'pending',
  'enabled',
  'refused',
  'unknown',
  'unavailable',
] as const
export type MDMActivationLockAtEnrolment = (typeof mdmActivationLockAtEnrolmentOutcomes)[number]
export const mdmTimeZoneAtEnrolmentStates = [
  'pending',
  'accepted',
  'refused',
  'unknown',
] as const
export interface MDMTimeZoneAtEnrolment {
  readonly timeZone: string
  readonly state: (typeof mdmTimeZoneAtEnrolmentStates)[number]
  readonly reason: string | null
}
// Why an iPhone or iPad cannot take an organisation-linked request now. The
// refused enable request carries the same value as its 409 cause.
export const mdmActivationLockServerUnavailableReasons = [
  'apple-business-not-connected',
  'device-not-eligible',
  'device-not-linked',
  'enrolment-inactive',
] as const
export type MDMActivationLockServerUnavailable = (typeof mdmActivationLockServerUnavailableReasons)[number]
export interface MDMActivationLockStatus {
  readonly serverEligible?: boolean
  readonly serverUnavailable?: MDMActivationLockServerUnavailable
  readonly serverCode?: { readonly confirmationId: string; readonly outcome: 'pending' | 'enabled' | 'refused' | 'unknown'; readonly escrowCurrent: boolean }
  readonly enrolmentId: string
  readonly custody: MDMActivationLockCustody
  readonly platform: 'ios' | 'macos' | null
  readonly windowStartedAt: string | null
  readonly windowEndsAt: string | null
  readonly lastRequestedAt: string | null
  readonly missedAt: string | null
  readonly escrowedAt: string | null
  readonly escrowCurrent: boolean
  readonly activationLockEnabled: boolean | null
  readonly activationLockObservedAt: string | null
  readonly macObservation:
    | { readonly state: 'locked' | 'unlocked'; readonly source: 'apple-business'; readonly observedAt: string }
    | { readonly state: 'unknown' | 'unsupported' | 'not-applicable'; readonly source: null; readonly observedAt: null }
    | null
}
// The closed reveal reason vocabulary; free text is never sent.
export const mdmSecretRevealReasonCodes = [
  'user_locked_out',
  'device_recovery',
  'security_investigation',
  'other',
] as const
export type MDMSecretRevealReasonCode =
  (typeof mdmSecretRevealReasonCodes)[number]
// The one response that carries a FileVault personal recovery key: the
// current key only (the previous fields are always null). The console keeps it
// only in the open reveal dialog and never stores, logs, caches or routes it.
export interface MDMFileVaultRecoveryKeyReveal {
  readonly deviceChannelId: string
  readonly recoveryKey: string
  readonly prkGeneration: number
  readonly escrowedAt: string
  readonly state: 'stale' | 'escrowed_verified' | 'rotation_pending'
  readonly previousRecoveryKey: null
  readonly previousGeneration: null
}
// The one response that carries the code. The console keeps it only in the
// open reveal dialog and never stores, logs or caches it.
export interface MDMActivationLockReveal {
  readonly enrolmentId: string
  readonly bypassCode: string
  readonly escrowedAt: string
  readonly escrowCurrent: boolean
}

// Recovery Lock custody for one Mac enrolment's device. The status and the
// change receipt never carry a password; only the one reveal response does.
export const mdmRecoveryLockSupports = ['supported', 'unsupported', 'not-applicable', 'unknown'] as const
export type MDMRecoveryLockSupport = (typeof mdmRecoveryLockSupports)[number]
export const mdmRecoveryLockStates = ['pending', 'verifying', 'current', 'superseded', 'failed', 'uncertain', 'cleared', 'retiring'] as const
export type MDMRecoveryLockState = (typeof mdmRecoveryLockStates)[number]
// A stored version is created by one of these; verify re-checks an existing one.
export const mdmRecoveryLockVersionOperations = ['set', 'rotate', 'clear', 'adopt'] as const
export type MDMRecoveryLockVersionOperation = (typeof mdmRecoveryLockVersionOperations)[number]
export const mdmRecoveryLockReadinessCredentials = ['none', 'pending', 'current', 'uncertain', 'cleared', 'stale', 'device-disagrees'] as const
export type MDMRecoveryLockReadinessCredential = (typeof mdmRecoveryLockReadinessCredentials)[number]
export interface MDMRecoveryLockCredential {
  readonly credentialId: string
  readonly operation: MDMRecoveryLockVersionOperation
  readonly state: MDMRecoveryLockState
  readonly generationCurrent: boolean
  readonly revealable: boolean
  readonly requestedAt: string
  readonly resolvedAt: string | null
}
export interface MDMRecoveryLockStatus {
  readonly enrolmentId: string
  readonly support: MDMRecoveryLockSupport
  readonly reason: string | null
  readonly enabled: boolean | null
  readonly observedAt: string | null
  readonly readiness: {
    readonly credential: MDMRecoveryLockReadinessCredential
    readonly ready: boolean
  }
  readonly credentials: readonly MDMRecoveryLockCredential[]
}
// verify and adopt name a stored version; set, rotate and clear never do.
export type MDMRecoveryLockChange =
  | { readonly operation: 'set' | 'rotate' | 'clear' }
  | { readonly operation: 'verify' | 'adopt'; readonly credentialId: string }
export interface MDMRecoveryLockReceipt {
  readonly enrolmentId: string
  readonly credentialId: string
  readonly commandUuid: string
  readonly operation: MDMRecoveryLockChange['operation']
  readonly state: 'pending' | 'verifying'
  readonly requestedAt: string
}
// The one response that carries a password. The console keeps it only in the
// open reveal dialog and never stores, logs or caches it.
export interface MDMRecoveryLockReveal {
  readonly enrolmentId: string
  readonly credentialId: string
  readonly password: string
  readonly state: 'pending' | 'verifying' | 'current' | 'uncertain' | 'retiring'
  readonly generationCurrent: boolean
}

export const mdmLocalAdminPrimaryAccounts = ['standard', 'administrator'] as const
export type MDMLocalAdminPrimaryAccount = (typeof mdmLocalAdminPrimaryAccounts)[number]
export const mdmLocalAdminStates = ['pending', 'current', 'superseded', 'failed', 'uncertain'] as const
export type MDMLocalAdminState = (typeof mdmLocalAdminStates)[number]
export const mdmLocalAdminOperations = ['create', 'rotate'] as const
export type MDMLocalAdminOperation = (typeof mdmLocalAdminOperations)[number]
export const mdmLocalAdminRotationBlocks = ['no-managed-account', 'change-open', 'account-guid-unknown', 'generation-unknown', 'rotation-not-confirmed'] as const
export type MDMLocalAdminRotationBlock = (typeof mdmLocalAdminRotationBlocks)[number]
// The managed administrator and primary account roles one ADE profile's
// policy chooses. No field has a default: the Owner names the account.
export interface MDMLocalAdminAccount {
  readonly adminShortName: string
  readonly adminFullName: string | null
  readonly adminHidden: boolean
  readonly primaryAccount: MDMLocalAdminPrimaryAccount
}
export interface MDMLocalAdminPolicy extends MDMLocalAdminAccount {
  readonly rotationIntervalDays: number
}
export interface MDMLocalAdminConflict {
  readonly enrolmentId: string
  readonly reason: 'short-name-exists'
}
// revision is the policy's revision, 0 when the profile has none. Every
// assigned Mac that already reports the managed short name is in conflicts.
export interface MDMLocalAdminProfile {
  readonly serverId: string
  readonly profileUuid: string
  readonly profileName: string
  readonly awaitDeviceConfigured: boolean
  readonly policy: MDMLocalAdminPolicy | null
  readonly revision: number
  readonly updatedAt: string | null
  readonly conflicts: readonly MDMLocalAdminConflict[]
  // Enrolled Macs released from Setup Assistant before the policy existed,
  // on positive current-generation evidence only. A count; names no Mac.
  readonly lateReleaseCount: number
}
// expectedRevision is the revision the save was made from; the server refuses
// a stale one with 409.
export interface MDMLocalAdminPolicySave extends MDMLocalAdminPolicy {
  readonly serverId: string
  readonly profileUuid: string
  readonly expectedRevision: number
}
export interface MDMLocalAdminCredential {
  readonly credentialId: string
  readonly operation: MDMLocalAdminOperation
  readonly state: MDMLocalAdminState
  readonly generationCurrent: boolean
  readonly revealable: boolean
  readonly requestedAt: string
  readonly resolvedAt: string | null
}
export interface MDMLocalAdminStatus {
  readonly enrolmentId: string
  readonly account: MDMLocalAdminAccount | null
  readonly currentCredentialId: string | null
  readonly rotationDueAt: string | null
  readonly rotationDue: boolean
  readonly rotationBlockedReason: MDMLocalAdminRotationBlock | null
  readonly credentials: readonly MDMLocalAdminCredential[]
}
export interface MDMLocalAdminReceipt {
  readonly enrolmentId: string
  readonly credentialId: string
  readonly commandUuid: string
  readonly operation: 'rotate'
  readonly state: 'pending'
  readonly requestedAt: string
}
// The one managed administrator response that carries a password. The
// console keeps it only in the open reveal dialog.
export interface MDMLocalAdminReveal {
  readonly enrolmentId: string
  readonly credentialId: string
  readonly adminShortName: string
  readonly password: string
  readonly state: 'pending' | 'current' | 'uncertain' | 'superseded'
  readonly generationCurrent: boolean
}

export interface MDMDeviceRead {
  readonly deviceId: string
  readonly agent: MDMDeviceAgentSource | null
  readonly mdm: MDMDeviceSource
}

export interface MDMDeviceIdentity {
  readonly deviceId: string
  readonly enrolmentId: string | null
}

export interface MDMDeviceAgentSource {
  readonly observationId: string
  readonly collectedAt: string
  readonly acceptedAt: string
  readonly profiles: {
    readonly status: 'observed' | 'unavailable'
    readonly items: readonly MDMInstalledProfile[]
  }
  readonly privacyGrants: {
    readonly status: 'observed' | 'not-collected'
    readonly fullDiskAccess: 'granted' | 'denied' | 'undetermined' | null
    readonly appManagement: 'granted' | 'denied' | 'undetermined' | null
  }
}

export interface MDMInstalledProfile {
  readonly identifier: string
  readonly uuid: string
  readonly displayName: string | null
  readonly organization: string | null
  readonly installedAt: string | null
  readonly scope: 'device' | 'user'
  readonly source: 'raw_upload' | 'enrolment' | 'other'
}

export interface MDMDeviceSource {
  readonly suggestedDeviceChannelId?: string
  readonly conflictingReport?: boolean
  readonly status: 'observed' | 'unavailable'
  readonly modelIdentifier: string | null
  readonly operatingSystem: string | null
  readonly osVersion: string | null
  readonly supportFlags: readonly MDMEnrolmentSupportFlag[]
  readonly profiles: MDMProviderProfiles
  readonly correlation: MDMCorrelation | null
  readonly correlationAuthor?: CorrelationAuthor
  readonly declarative: MDMDeclarative
  readonly fileVault: MDMFileVaultVerdict | null
  readonly lockState?: MDMLockState
  readonly fileVaultRotation?: MDMFileVaultRotation
  readonly setupAssistantRelease?: MDMSetupAssistantRelease
}

// Advisory Owner metadata for releasing an ADE Mac waiting in Setup Assistant
// (DeviceConfigured through the remote-operations route). The server
// re-proves every predicate when the release is requested.
export interface MDMSetupAssistantRelease {
  readonly enrolmentId: string
  readonly ade: boolean
  readonly awaitingConfiguration: boolean | null
  readonly observedAt: string | null
  readonly available: boolean
  readonly reason: string | null
}

export interface MDMFileVaultRotation {
  readonly deviceChannelId: string
  readonly available: boolean
  readonly reason: string | null
  readonly state: 'queued' | 'in_flight' | 'awaiting_confirmation' | 'unknown_outcome' | 'completed' | 'failed' | null
}

export interface MDMFileVaultRotationReceipt {
  readonly rotationId: string
  readonly deviceChannelId: string
  readonly enrolmentId: string
  readonly commandUuid: string
  readonly fromGeneration: number
  readonly state: 'queued'
  readonly requestedAt: string
  readonly expiresAt: string
}

export type MDMLockSupport = 'supported' | 'unsupported' | 'not-applicable' | 'unknown'

export interface MDMLockVerdict {
  readonly support: MDMLockSupport
  readonly reason: string | null
}

export interface MDMLockReport extends MDMLockVerdict {
  readonly enabled: boolean | null
  readonly observedAt: string | null
}

export interface MDMActivationLockReport extends MDMLockReport {
  readonly bypassEscrow: MDMLockVerdict
}

export interface MDMLockState {
  readonly recoveryLock: MDMLockReport
  readonly activationLock: MDMActivationLockReport
  readonly evidence: {
    readonly platform: string | null
    readonly appleSilicon: boolean | null
    readonly supervised: boolean | null
    readonly enrolmentMode: string | null
    readonly ade: boolean
  }
}

export interface MDMFileVaultVerdict {
  readonly state: string
  readonly recoverable: boolean
  readonly anomalyOpen: boolean
  readonly revealedSinceRotation: boolean
  readonly lastRejectionReason?: string
  /** Scheduled rotation interval of the effective FileVault document; null is none. */
  readonly rotationIntervalMonths: number | null
  /** When the current escrowed key is due for its scheduled rotation; null without a schedule or a current key. */
  readonly nextRotationDueAt: string | null
  /** The due rotation still has not replaced the key the overdue grace after it was due. */
  readonly rotationOverdue: boolean
}

export interface MDMEnrolmentSupportFlag {
  readonly code: 'unsupported_os_floor'
  readonly minimumOSVersion: '27.0'
}

export interface MDMDeclarative {
  readonly status: 'observed' | 'unavailable'
  readonly channels: readonly MDMDeclarativeChannel[]
}

const maintenanceJobs = ['status-subscriptions', 'app-configuration', 'enterprise-verification', 'push-rewake'] as const
export type MaintenanceJob = typeof maintenanceJobs[number]

export interface MDMDeclarativeChannel {
  readonly maintenanceRetries?: readonly MaintenanceJob[]
 readonly agentPackages: readonly AgentPackageStatus[]
 readonly agentPackagesTruncated?: true
  readonly enrolmentId: string
  readonly channel: 'device' | 'user'
  readonly enabled: boolean
  readonly enabledAt: string | null
  readonly enabledBy: string | null
  readonly enabledByDisplayName: string | null
  readonly supervisionKnown: boolean
  readonly supervised: boolean | null
  readonly preSyncRefusal: MDMPreSyncRefusal
  readonly capabilities: 'advertised' | 'not-reported' | 'unreadable'
  readonly manifestWithheld: boolean
  readonly manifestRecomputeFailedAt: string | null
  readonly manifestEvaluationKind?: 'stale-answer' | 'evaluation-failed'
  readonly statusEntriesDropped?: number
  readonly assignedCount: number
  readonly lastReportAt: string | null
  readonly lastFullReportAt: string | null
  readonly drift: 'converged' | 'drifting' | 'unreported'
  readonly declarations: readonly MDMDeclarationState[]
  readonly receipts: readonly MDMDeclarativeReceipt[]
  readonly statusFacts: readonly MDMDeclarativeFact[]
  readonly inventoryFacts: readonly MDMDeclarativeFact[]
  readonly deviceFacts: MDMTypedDeviceFacts
}

export interface MDMTypedDeviceFacts {
  readonly schemaVersion: 2 | 3 | 4 | 5 | 6
  readonly items: readonly MDMTypedItem[]
}
export interface MDMTypedItem {
  readonly statusItem: string
  readonly kind: 'string' | 'boolean' | 'accounts' | 'certificates' | 'apps' | 'packages' | 'software-update-install-reason' | 'software-update-pending-version' | 'software-update-failure-reason' | 'background-tasks'
  readonly state: 'reported' | 'partial' | 'unreported' | 'invalid'
  readonly observedAt: string | null
  readonly reportId: string | null
  readonly value: string | boolean | readonly MDMTypedRecord[] | readonly BackgroundTaskRegistration[] | SoftwareUpdateInstallReason | SoftwareUpdatePendingVersion | SoftwareUpdateFailureReason | null
}
export interface BackgroundTaskRegistration extends MDMTypedRecord {
  readonly uid: number
  readonly path: string
  readonly state: 'not-registered' | 'enabled' | 'requires-approval' | 'not-found'
  readonly type: 'daemon' | 'agent' | 'login-item' | 'app' | 'user-item'
  readonly 'code-signature'?: string
  readonly launchd?: { readonly label: string; readonly program: string; readonly checksum: string; readonly 'device-management'?: { readonly 'configuration-identifier': string; readonly 'asset-identifier': string } }
}
export interface FirewallSettings {
 readonly FirewallEnabled?: boolean
 readonly BlockAllIncoming?: boolean
 readonly StealthMode?: boolean
 readonly Applications?: readonly { readonly Allowed?: boolean; readonly BundleID?: string; readonly Name?: string }[]
 readonly LoggingEnabled?: boolean
 readonly LoggingOption?: 'throttled' | 'brief' | 'detail'
}
export interface MDMSecurityControl {
 readonly control: 'passcode' | 'disk-management' | 'background-tasks' | 'firewall' | 'gatekeeper' | 'system-extension' | 'managed-login-item' | 'notifications'
 readonly source: 'none' | 'ddm' | 'inventory'
 readonly availability: 'unavailable' | 'unreported' | 'reported' | 'partial' | 'invalid'
 readonly reason: string | null
 readonly provenance: { readonly path: string; readonly observedAt: string; readonly reportId: string | null } | null
 readonly value: { readonly registrations?: readonly BackgroundTaskRegistration[]; readonly firewall?: FirewallSettings } | null
}
export interface MDMSecurityBaselineRead {
 readonly deviceId: string
 readonly status: 'observed' | 'unavailable'
 readonly channels: readonly { readonly enrolmentId: string; readonly channel: 'device' | 'user'; readonly baseline: { readonly schemaVersion: 1; readonly controls: readonly MDMSecurityControl[] } }[]
}

export interface SoftwareUpdateInstallReason { readonly reason: readonly string[]; readonly 'declaration-id'?: string }
export interface SoftwareUpdatePendingVersion { readonly 'os-version': string; readonly 'build-version': string; readonly 'target-local-date-time'?: string }
export interface SoftwareUpdateFailureReason { readonly count: number; readonly reason?: string; readonly timestamp?: string }
export interface MDMTypedRecord {
  readonly identifier: string
  readonly observedAt: string
  readonly reportId: string
  readonly 'declaration-identifier'?: string
  readonly 'visible-name'?: string
  readonly username?: string
  readonly hostname?: string
  readonly port?: number
  readonly 'calendar-url'?: string
  readonly 'are-calendars-enabled'?: boolean
  readonly 'are-reminders-enabled'?: boolean
  readonly 'are-contacts-enabled'?: boolean
  readonly 'are-notes-enabled'?: boolean
  readonly 'is-mail-enabled'?: boolean
  readonly 'is-enabled'?: boolean
  readonly 'subject-summary'?: string
  readonly 'is-identity'?: boolean
  readonly name?: string
  readonly 'external-version-id'?: number
  readonly version?: string
  readonly 'short-version'?: string
  readonly state?: string
  readonly 'update-state'?: string
}

export interface MDMPreSyncRefusal {
  readonly refused: boolean
  readonly reason: string | null
}

export interface MDMDeclarativeReceipt {
  readonly commandUuid: string
  readonly queueId: string
  readonly requestedAt: string
  readonly queueStage: string
  readonly resultStage: string | null
  readonly receivedAt: string | null
  readonly failureStage: string | null
}

export interface MDMDeclarativeFact {
  readonly path: string
  readonly value: unknown
  readonly source: string
  readonly observedAt: string
}

export interface MDMDeclarationState {
  readonly identifier: string
  readonly class: 'activation' | 'configuration' | 'asset' | 'management'
  readonly state:
    | 'unexpected'
    | 'pending'
    | 'stale-token'
    | 'invalid'
    | 'inactive'
    | 'matched'
  readonly active: boolean | null
  readonly valid: string | null
  readonly reasonCodes: readonly string[]
}

export interface MDMProviderProfiles {
  readonly status: 'observed' | 'unavailable'
  readonly items: readonly MDMProviderProfile[]
}

export interface MDMProviderProfile {
  readonly identifier: string
  readonly uuid: string
  readonly displayName: string | null
  readonly organization: string | null
  readonly managed: boolean
  readonly source: 'raw_upload' | 'enrolment' | 'other'
}

export interface MDMLinkRecord {
  readonly serialNumber: string
  readonly modelIdentifier: string
  readonly osVersion: string
  readonly lastContactAt: string | null
  readonly enrolledAt: string
}

export interface MDMLinkSuggestionPage {
  readonly items: readonly MDMLinkSuggestion[]
  readonly nextCursor?: string
}

export interface MDMLinkSuggestion {
  readonly enrolmentId: string
  readonly deviceChannelId: string
  readonly status: 'high' | 'conflict'
  readonly enrolment: MDMLinkRecord
  readonly agents: readonly (MDMLinkRecord & { readonly deviceId: string; readonly name: string; readonly lastReportAt: string })[]
}

export interface MDMCorrelation {
  readonly status: 'verified' | 'high' | 'uncorrelated' | 'conflict'
  readonly confidence: 'verified' | 'high' | 'none'
  readonly evidence: {
    readonly basis: 'complete-current-tuple' | 'conflicting-current-tuples' | 'current-correlation-evaluation'
    readonly tuple: 'complete' | 'conflict' | 'unavailable'
  }
  readonly evaluatedAt: string
}

export type MDMEnrolmentProfilePlatform = 'macOS' | 'iOS' | 'tvOS' | 'visionOS'

export interface MDMEnrolmentProfileReceipt {
  readonly issuanceId: string
  readonly issuedByOwnerUserId: string
  readonly issuedAt: string
  readonly expiresAt: string
  readonly profileUuid: string
  readonly mdmUuid: string
  readonly scepUuid: string
  readonly profileSha256: string
  readonly accessRights: 8191
}

// The one-time delivery of a signed enrolment profile. `profile` is the
// canonical padded base64 of the CMS bytes and carries a bearer challenge.
export type MDMIssuedEnrolmentProfileState = 'unused' | 'used' | 'expired' | 'withdrawn'

export interface MDMIssuedEnrolmentProfile {
  readonly issuanceId: string
  readonly issuedAt: string
  readonly expiresAt: string
  readonly state: MDMIssuedEnrolmentProfileState
  readonly issuedByOwnerUserId: string
  readonly issuedByOwnerName: string | null
  /** The agent credential that issued it; null for a browser session. */
  readonly credential: { readonly id: string; readonly name: string } | null
  /** Observed hold deadline for a fresh retry, not validity of the downloaded file. */
  readonly retryNotBefore?: string
}

export interface MDMEnrolmentProfileIssue {
  readonly schemaVersion: 1
  readonly delivery: 'issued'
  readonly platform: MDMEnrolmentProfilePlatform
  readonly receipt: MDMEnrolmentProfileReceipt
  readonly profile: string
}

// Releasing a device channel for re-enrolment checks out and disables the
// channel's held enrolments; it writes no tombstone and revokes no identity.
export interface MDMEnrolmentChannelReleaseReceipt {
  readonly releaseId: string
  readonly releasedByOwnerUserId: string
  readonly releasedAt: string
  readonly targetEnrolmentId: string
  readonly enrolmentCount: number
  readonly publicState: 'released'
}

export interface MDMEnrolmentChannelRelease {
  readonly schemaVersion: 1
  readonly receipt: MDMEnrolmentChannelReleaseReceipt
}

// Ending a first-enrolment hold early revokes the identities that held a
// channel with no enrolment yet, so the refused profile's device may enrol.
export interface MDMEnrolmentHoldEndReceipt {
  readonly holdEndId: string
  readonly endedByOwnerUserId: string
  readonly endedAt: string
  readonly targetIssuanceId: string
  readonly identityCount: number
  readonly publicState: 'ended'
}

export interface MDMEnrolmentHoldEnd {
  readonly schemaVersion: 1
  readonly receipt: MDMEnrolmentHoldEndReceipt
}

// Retirement permanently denies the old identities. Fresh enrolment can
// return the device to this record without restoring those identities.
export interface MDMEnrolmentRetirementReceipt {
  readonly retirementId: string
  readonly retiredByOwnerUserId: string
  readonly retiredAt: string
  readonly targetEnrolmentId: string
  readonly enrolmentIds: readonly string[]
  readonly publicState: 'retired'
  readonly identityDisposition: 'retired-enrolment-denied'
  readonly identityCount: number
  readonly lineageCount: number
  readonly parkedCommandCount: number
}

export interface MDMEnrolmentRetirement {
  readonly schemaVersion: 1
  readonly receipt: MDMEnrolmentRetirementReceipt
}

// Reviewed retirement of inactive MDM enrolments. The owner sets a threshold
// (zero is off), reads the candidates, then confirms a selection; the server
// re-checks each one and retires only those still inactive.
export interface MDMInactiveRetirementSettings {
  readonly thresholdDays: number
  readonly excludedGroupIds: readonly string[]
  readonly revision: number
  readonly updatedAt: string | null
  readonly updatedByOwnerUserId: string | null
}

export interface MDMInactiveRetirementSettingsRead {
  readonly schemaVersion: 1
  readonly settings: MDMInactiveRetirementSettings
  readonly minimumDays: number
  readonly maximumDays: number
}

export interface MDMInactiveRetirementSettingsUpdate {
  readonly thresholdDays: number
  readonly excludedGroupIds: readonly string[]
  readonly expectedRevision: number
}

export interface MDMInactiveRetirementCandidate {
  readonly enrolmentId: string
  readonly platform: string | null
  readonly lastSeenAt: string
  readonly inactiveDays: number
}

export interface MDMInactiveRetirementCandidates {
  readonly schemaVersion: 1
  readonly enabled: boolean
  readonly thresholdDays: number
  readonly evaluatedAt: string
  readonly cutoff: string | null
  readonly candidates: readonly MDMInactiveRetirementCandidate[]
  readonly truncated: boolean
  readonly withheldUnprovenMembership: number
}

export interface MDMInactiveRetirementOutcome {
  readonly enrolmentId: string
  readonly outcome: 'retired' | 'skipped' | 'not-attempted'
  readonly reason?: string
  readonly receipt?: MDMEnrolmentRetirementReceipt
}

export interface MDMInactiveRetirementResult {
  readonly schemaVersion: 1
  readonly evaluatedAt: string
  readonly outcomes: readonly MDMInactiveRetirementOutcome[]
  readonly halted?: string
}

export interface MDMUncorrelatedEnrolment {
  readonly modelIdentifier: string | null
  readonly operatingSystem: string | null
  readonly osVersion: string | null
  readonly supportFlags: readonly MDMEnrolmentSupportFlag[]
  readonly correlation: MDMCorrelation & {
    readonly status: 'uncorrelated' | 'conflict'
    readonly confidence: 'none'
  }
}

export const fleetCheckInHours = 7 * 24
const fleetPostureChecks = ['verdict', 'storage-encryption', 'os-current', 'agent-reporting', 'homebrew-policy-conformance', 'homebrew-current'] as const
const fleetPostureStates = ['compliant', 'non-compliant', 'stale', 'unknown', 'excepted', 'not-applicable', 'switched-off', 'evaluation-error'] as const

export interface FleetPostureChange {
  readonly check: (typeof fleetPostureChecks)[number]
  readonly state: (typeof fleetPostureStates)[number]
  readonly changedAt: string
}

export interface FleetCheckInWindow {
  readonly startsAt: string
  readonly policyPublications?: readonly string[]
}

export interface DeviceList {
  readonly readOnlyFields?: readonly ('tags' | 'updateRing')[]
  readonly items: readonly DeviceSummary[]
  readonly nextCursor: string | null
  readonly livenessEvaluation: LivenessEvaluation
  readonly checkInWindow?: FleetCheckInWindow
}

// This stays hand-maintained because accepting a new server field without
// validating it would turn a contract break into silently ignored data. The
// generated fixture contract tests it against ownerread.Device.
export const ownerDeviceParserFields = {
  required: ['id', 'name', 'placement', 'platform', 'authorityStatus', 'liveness', 'lastSeenAt', 'createdAt', 'revokedAt', 'retiredAt', 'retiredByOwnerUserId', 'enrollmentApprovalSource', 'approvingOwnerUserId', 'sourceVersions', 'endpointUpdateVariant', 'facts', 'ddmFacts', 'mdmEnrolment', 'runtimeSurfaceStatus'],
  optional: ['deviceName', 'logicalName', 'modelName', 'updateRing', 'livenessEvaluation', 'approvingOwnerDisplayName', 'assignedUser', 'assetTag', 'department', 'location', 'checkInHours', 'postureChanges', 'disk', 'scopedPolicyPublications', 'scriptReadiness', 'linuxFormulaExecutor'],
} as const

export interface DeviceRetirementMember {
  readonly deviceId: string
  readonly authorityVersion: number
}

export interface DeviceRetirementReceipt {
  readonly schemaVersion: 1
  readonly retirementId: string
  readonly retiredByOwnerUserId: string
  readonly committedAt: number
  readonly publicState: 'retired'
  readonly members: readonly DeviceRetirementMember[]
}

export interface DeviceRetirementResult {
  readonly messageType: 'device-retirement-result'
  readonly protocolVersion: 1
  readonly receipt: DeviceRetirementReceipt
}

export type PackageKind = 'formula' | 'cask'

export type HomebrewInventoryCatalogueAvailabilityStatus =
  | 'bottle'
  | 'no-bottle'
  | 'hard-refused'

export interface HomebrewInventoryCatalogueAvailability {
  readonly platform: DevicePlatform
  readonly architecture: 'arm64' | 'x86_64'
  readonly status: HomebrewInventoryCatalogueAvailabilityStatus
  readonly bottleTag: string | null
}

export interface HomebrewInventoryItem {
  readonly kind: PackageKind
  readonly tap: string | null
  readonly token: string
  readonly installedVersions: readonly string[]
  readonly currentVersion: string | null
  readonly outdated: boolean
}

export interface HomebrewInventoryCatalogueMetadata {
  readonly kind: PackageKind
  readonly identity: string
  readonly displayName: string
  readonly description: string | null
  readonly homepage: string | null
  readonly availableVersion: string | null
  readonly availability: HomebrewInventoryCatalogueAvailability
}

export interface HomebrewInventory {
  readonly deviceId: string
  readonly collectedAt: string
  readonly acceptedAt: string
  readonly catalogueMetadata: readonly HomebrewInventoryCatalogueMetadata[]
  readonly catalogueMetadataComplete: boolean
  readonly items: readonly HomebrewInventoryItem[]
  readonly itemsComplete: boolean
  readonly nextCursor: string | null
}

export type HomebrewComplianceStatus = 'not-evaluated' | 'compliant' | 'non-compliant'

export type HomebrewContainmentOutcome =
  | 'policy-unavailable-or-corrupt'
  | 'target-denied'
  | 'prediction-unavailable-or-ambiguous'
  | 'predicted-member-denied'
  | 'pre-state-changed'
  | 'executed-contained'
  | 'executed-with-admitted-divergence'
  | 'execution-failed-contained'
  | 'containment-breach'
  | 'containment-unknown'

export interface HomebrewBreachReview {
  readonly executionId: string
  readonly outcome: 'containment-breach' | 'containment-unknown'
  readonly acceptedAt: string
  readonly operation: 'install' | 'upgrade' | 'uninstall'
  readonly targetKind: PackageKind
  readonly targetIdentity: string
  readonly inventoryCollectedAt: string | null
  readonly changes: readonly {
    readonly kind: PackageKind
    readonly identity: string
    readonly changeKind: 'added' | 'changed' | 'removed'
    readonly admission: 'admitted' | 'denied'
    readonly presence: 'unknown' | 'installed' | 'not-installed'
  }[]
  readonly statusAfterClearance: 'compliant' | 'not-evaluated'
  readonly smartGroupChanges: readonly {
    readonly groupId: string
    readonly groupName: string
    readonly change: 'join' | 'leave' | 'unavailable'
  }[]
}

export interface HomebrewCompliance {
  readonly deviceId: string
  readonly status: HomebrewComplianceStatus
  readonly firstViolationAt: string | null
  readonly lastViolationAt: string | null
  readonly latestExecutionId: string | null
  readonly latestOutcome: HomebrewContainmentOutcome | null
  readonly latestViolation?: {
    readonly executionId: string
    readonly outcome: 'containment-breach' | 'containment-unknown'
  }
}

export type DiagnosticsLevel = 'error' | 'info' | 'debug'
export type DiagnosticsSource = 'device' | 'group' | 'fleet' | 'default'

export interface DiagnosticsLevels {
  readonly daemon: DiagnosticsLevel
  readonly containment: DiagnosticsLevel
  readonly rootHelper: DiagnosticsLevel
}

export interface DiagnosticsConfiguration {
  readonly levels: DiagnosticsLevels
  readonly issuedAt: number
  readonly expiresAt: number
  readonly source?: DiagnosticsSource
}

export interface DiagnosticsLevelsRequest {
  readonly levels: DiagnosticsLevels
  readonly expiresInSeconds: number
}

export interface DiagnosticsOverrideEntry extends DiagnosticsConfiguration {
  readonly id: string
  readonly name: string
}

export interface DiagnosticsOverridePage {
  readonly groups: readonly DiagnosticsOverrideEntry[]
  readonly devices: readonly DiagnosticsOverrideEntry[]
  readonly nextGroupCursor: string | null
  readonly nextDeviceCursor: string | null
}

export interface HomebrewInventoryHistoryItem {
  readonly observationId: string
  readonly collectedAt: string
  readonly acceptedAt: string
  readonly lastSeenCollectedAt: string
  readonly lastSeenAcceptedAt: string
  readonly agentVersion: string
  readonly homebrewVersion: string
  readonly workbrewVersion: string | null
  readonly projectionOutcome: 'baseline' | 'advanced-changed'
  readonly changesComplete: boolean
}

export interface HomebrewInventoryHistory {
  readonly deviceId: string
  readonly items: readonly HomebrewInventoryHistoryItem[]
  readonly nextCursor: string | null
}

export interface HomebrewInventoryPackageChange {
  readonly kind: PackageKind
  readonly identity: string
  readonly changeKind: 'added' | 'removed' | 'changed'
  readonly beforeInstalledVersions: readonly string[]
  readonly afterInstalledVersions: readonly string[]
  readonly beforeInstalledVersionCount: number
  readonly afterInstalledVersionCount: number
  readonly versionsComplete: boolean
}

export interface HomebrewInventoryHistoryDiff {
  readonly deviceId: string
  readonly fromObservationId: string
  readonly toObservationId: string
  readonly changesComplete: boolean
  readonly changes: readonly HomebrewInventoryPackageChange[]
  readonly nextCursor: string | null
}

export interface PackageCurrentDevice {
  readonly deviceId: string
  readonly deviceName: string
  readonly firstObservedAt: string
}

export interface PackageCurrentDevicePage {
  readonly kind: PackageKind
  readonly identity: string
  readonly items: readonly PackageCurrentDevice[]
  readonly nextCursor: string | null
}

export interface FleetPackage {
  readonly kind: PackageKind
  readonly identity: string
  readonly devicesInstalled: number
  readonly outdatedDevices: number
  readonly dependencyCount: number
  readonly dependentCount: number
  readonly installation: 'explicit' | 'transitive'
  readonly asOf: string
  readonly versionSummary?: FleetPackageVersionSummary
}
export interface FleetPackageVersionCount {
  readonly version: string
  readonly endpointCount: number
}
export interface FleetPackageVersionSummary {
  readonly installed: readonly FleetPackageVersionCount[]
  readonly current: readonly FleetPackageVersionCount[]
  readonly unknownCurrentEndpoints: number
  readonly truncated: boolean
}
export interface FleetPackagePage { readonly items: readonly FleetPackage[]; readonly truncated: boolean }
export interface FleetPackageDevice {
  readonly deviceId: string
  readonly deviceName: string
  readonly installedVersions: readonly string[]
  readonly outdated: boolean
  readonly currentVersion: string | null
  readonly installation: 'explicit' | 'transitive'
  readonly asOf: string
}
export interface FleetPackageDetail { readonly kind: PackageKind; readonly identity: string; readonly devices: readonly FleetPackageDevice[]; readonly truncated: boolean }
export interface LicenseRollup { readonly license: string | null; readonly devices: number; readonly formulae: number }
export interface LicenseRollupPage { readonly items: readonly LicenseRollup[] }
export interface ObservedTap { readonly name: string; readonly devices: number; readonly packages: number }
export interface ObservedTapPage { readonly items: readonly ObservedTap[]; readonly truncated: boolean }
export interface DashboardCount { readonly count: number; readonly observedAt: string | null }
export interface DashboardManagementCounts {
  readonly agentOnly: number
  readonly mdmOnly: number
  readonly dualChannel: number
}
export interface DashboardPackage { readonly kind: PackageKind; readonly identity: string; readonly deviceCount: number }
export interface DashboardPolicyDevice {
  readonly id: string
  readonly name: string
  readonly source: 'agent' | 'enrolment'
  readonly homebrew: boolean
  readonly mdm: boolean
  readonly observedAt: string
}
export interface InvalidDeclarationPage {
  readonly total: number
  readonly items: readonly {
    readonly enrolmentId: string
    readonly device: string
    readonly name: string
    readonly class: string
    readonly identifier: string
    readonly observedAt: string
    readonly focusKey?: string
  }[]
}

export interface FleetDashboard {
  readonly dailyHistory?: FleetTrendRead
  readonly outdatedPackages?: DashboardCount & { readonly packages: readonly DashboardPackage[] }
  readonly agentReleaseMismatch?: DashboardCount
  readonly liveness?: {
    readonly current: number
    readonly stale: number
    readonly neverSeen: number | null
    readonly retired: number
    readonly observedAt: string | null
    readonly linuxOnly?: boolean
    readonly currentByManagement?: DashboardManagementCounts
    readonly staleByManagement?: DashboardManagementCounts
  }
  readonly policyDeviation?: DashboardCount & {
    readonly byManagement?: DashboardManagementCounts
    readonly stalePosture?: number
    readonly unknownPosture?: number
    readonly devices?: readonly DashboardPolicyDevice[]
  }
  readonly operations?: {
    readonly running: number
    readonly queued: number
    readonly recentlyFailed: number
    readonly completedFailures?: { readonly count: number; readonly observedAt: string }
    readonly observedAt: string | null
    readonly latestFailure?: { readonly operationId: string | null; readonly observedAt: string }
  }
  readonly mdmPushExpiry?: { readonly expiresAt: string; readonly observedAt: string }
  readonly mdmDeclarations?: {
    readonly invalid: number
    readonly observedAt: string
    readonly firstIdentifier: string | null
    readonly firstName?: string
    readonly firstInvalid?: { readonly enrolmentId: string; readonly observedAt: string; readonly focusKey: string }
  }
}

export interface PackageHistoryEvent {
  readonly deviceId: string
  readonly deviceName: string
  readonly observationId: string
  readonly changeKind: HomebrewInventoryPackageChange['changeKind']
  readonly occurredAt: string
  readonly beforeInstalledVersions: readonly string[]
  readonly afterInstalledVersions: readonly string[]
  readonly beforeInstalledVersionCount: number
  readonly afterInstalledVersionCount: number
  readonly versionsComplete: boolean
}

export interface PackageHistoryEventPage {
  readonly kind: PackageKind
  readonly identity: string
  readonly items: readonly PackageHistoryEvent[]
  readonly nextCursor: string | null
}

export interface HomebrewComplianceHistoryItem {
  readonly executionId: string
  readonly operation: 'install' | 'upgrade' | 'uninstall'
  readonly targetKind: PackageKind
  readonly targetIdentity: string
  readonly effectiveRevision: number
  readonly outcome: HomebrewContainmentOutcome
  readonly status: Exclude<HomebrewComplianceStatus, 'not-evaluated'>
  readonly acceptedAt: string
  readonly clearance?: {
    readonly actorUserId: string
    readonly clearedAt: string
    readonly reason: string
  }
}

export interface HomebrewComplianceHistory {
  readonly deviceId: string
  readonly items: readonly HomebrewComplianceHistoryItem[]
  readonly nextCursor: string | null
}

export type PackageAdoptionState = 'absent' | 'adopted' | 'platform-installed' | 'conflict'
export type PackageAdoptionConflict = 'wrong-tap' | 'mixed-tap' | 'tap-unverifiable' | 'out-of-window' | 'version-unverifiable'

// One package the device's delivered policy requires, and where it came from.
export interface PackageAdoptionItem {
  readonly kind: PackageKind
  readonly identity: string
  readonly state: PackageAdoptionState
  readonly conflict: PackageAdoptionConflict | null
  readonly minimumVersion: string | null
  readonly observedVersions: readonly string[]
  readonly observedTaps: readonly string[]
  readonly installExecutionId: string | null
  readonly effectiveRevision: number
  readonly decidedAt: string
  readonly confirmedAt: string
  readonly stale: boolean
}

export interface PackageAdoptionPage {
  readonly deviceId: string
  readonly items: readonly PackageAdoptionItem[]
}

export interface DeviceTimelineItem {
  readonly kind: 'enrollment' | 'check-in'
  readonly occurredAt: string
}

export interface DeviceTimeline {
  readonly deviceId: string
  readonly items: readonly DeviceTimelineItem[]
  readonly nextCursor: string | null
}

export type PolicyAdmission = 'open' | 'allowlist'

export interface PolicySection {
  readonly admission: PolicyAdmission
  readonly allowed: readonly string[]
  readonly required: readonly string[]
  readonly prohibited: readonly string[]
}

export interface PolicyDocument {
  readonly id: string | null
  readonly revision: number
  readonly activatedAt: string | null
  readonly activatedByOwnerUserId: string | null
  readonly administratorContact: PolicyAdministratorContact | null
  readonly formulae: PolicySection
  readonly casks: PolicySection
}

export interface PolicyTermsDocument extends PolicyDocument {
  readonly forbiddenLicences: readonly string[]
  readonly forbiddenPackages: readonly PolicyPackageReference[]
  readonly allowedTaps: readonly string[]
  readonly tapTrustTerms: readonly { readonly identity: string; readonly remote: string }[]
  readonly upgradeSafety?: UpgradeSafetyIntent
}

export interface UpgradeSafetyIntent {
  readonly quietHours: {
    readonly startMinute: number
    readonly endMinute: number
    readonly timeZone: string
  }
  readonly packages: readonly {
    readonly package: PolicyPackageReference
    readonly targetVersion: string
    readonly blockingBehavior: 'defer' | 'notify-then-proceed' | 'proceed'
    readonly blockingProcesses: readonly { readonly kind: 'bundle-identifier'; readonly value: string }[]
    readonly deadlineOffsetSeconds: number | null
  }[]
}

export interface PolicyPackageReference {
  readonly kind: 'formula' | 'cask'
  readonly identity: string
}

export interface PolicyAdministratorContact {
  readonly email: string
}

export interface PolicyView {
  readonly policy: PolicyTermsDocument
}

export interface PolicyActivationRequest {
  readonly expectedRevision: number
  readonly formulae: PolicySection
  readonly casks: PolicySection
  readonly administratorContact: PolicyAdministratorContact | null
}

export interface PolicyActivationReceipt {
  readonly policyId: string
  readonly revision: number
  readonly activatedAt: string
  readonly activatedByOwnerUserId: string
}

export interface PolicyActivationResult {
  readonly status: 'activated' | 'replayed'
  readonly receipt: PolicyActivationReceipt
}

// OIDC discovery remains server-owned. The browser supplies only the intended
// issuer, client binding, and immutable secret custody coordinates; it never
// supplies provider endpoints or a plaintext secret.
export interface OIDCConnection {
  readonly issuer: string
  readonly clientId: string
  readonly redirectUri: string
  readonly jitEnabled: boolean
  readonly revision: number
  readonly secretReferenceConfigured: boolean
}

export interface OIDCConnectionView {
  readonly connection: OIDCConnection | null
}

export type AdmissionQuotaSurface = 'oidc-authorization'

export type AdmissionQuotaState = 'available' | 'cooldown' | 'limited' | 'unavailable'

// The server owns all capacity, refill and cooldown calculations. The UI sees
// only a closed operational state and (where safe) a server-selected retry time.
export interface AdmissionQuotaItem {
  readonly surface: AdmissionQuotaSurface
  readonly state: AdmissionQuotaState
  readonly retryAt: string | null
}

export interface AdmissionQuotaView {
  readonly items: readonly AdmissionQuotaItem[]
  readonly usage: readonly AccountQuotaUsage[]
}

// Aggregate governance use is visible only after server-side GovernanceRead
// authorization. It contains no address, device-user, or admission-key data.
export interface AccountQuotaUsage {
  readonly scope: 'account-email-sends'
  readonly consumption: number
  readonly ceiling: number
  readonly windowEndsAt: string | null
}

export interface RetentionPolicy {
  readonly rawEvidenceRetentionDays: number
  readonly historyRetentionDays: number
  readonly maintenanceCadenceSeconds: number
  readonly maintenanceBatchSize: number
  readonly revision: number
}

export interface RetentionPolicyView {
  readonly policy: RetentionPolicy
}

export interface RetentionPreviewItem {
  readonly retentionClass: 'raw-inventory-evidence' | 'normalized-inventory-history'
  readonly cutoffAt: string
  readonly affectedCount: number
}

export interface RetentionPreview {
  readonly policy: RetentionPolicy
  readonly items: readonly RetentionPreviewItem[]
}

export interface RetentionPolicyUpdateRequest {
  readonly expectedRevision: number
  readonly rawEvidenceRetentionDays: number
  readonly historyRetentionDays: number
  readonly maintenanceCadenceSeconds: number
  readonly maintenanceBatchSize: number
}

export interface RetentionPolicyUpdateResult {
  readonly status: 'updated' | 'replayed'
  readonly policy: RetentionPolicy
}

export type MaintenanceDomain = 'ade_device_sync' | 'external_device_metadata' | 'invitation' | 'quota' | 'retention' | 'transient'
export type MaintenanceReceiptState = 'absent' | 'recorded'
export type MaintenanceCursorState = 'uninitialized' | 'scheduled' | 'run-attached'
export type MaintenanceLeaseState = 'none' | 'active' | 'expired'
export type MaintenanceDueState = 'unknown' | 'not-configured' | 'scheduled' | 'due' | 'overdue'
export type MaintenanceLastErrorClass = 'none' | 'task-failed' | 'run-interrupted' | 'lease-renewal-failed' | 'schedule-invalid' | 'storage-unavailable'
export type MaintenanceBacklogState = 'unknown' | 'not-indicated' | 'possible'

// This intentionally exposes only the closed health projection. It is not a
// maintenance control surface and does not provide cursors, leases, counts,
// IDs, or raw error information.
export interface MaintenanceHealthDomain {
  readonly domain: MaintenanceDomain
  readonly receiptState: MaintenanceReceiptState
  readonly lastCompletedAt: string | null
  readonly cursorState: MaintenanceCursorState
  readonly leaseState: MaintenanceLeaseState
  readonly dueState: MaintenanceDueState
  readonly lastErrorClass: MaintenanceLastErrorClass
  readonly lastErrorAt: string | null
  readonly backlogState: MaintenanceBacklogState
}

export interface MaintenanceHealthView {
  readonly domains: readonly MaintenanceHealthDomain[]
}

export type ReadOnlyCommand = 'config' | 'doctor' | 'info' | 'leaves' | 'list' | 'outdated' | 'search' | 'services' | 'deps' | 'uses'
export interface CommandOutputSummary {
  readonly schemaId: 'urn:brewmdm:protocol:operation-output-summary:v1'
  readonly protocolVersion: 1
  readonly stdoutCategories: readonly string[]
  readonly stderrCategories: readonly string[]
  readonly termination: string
}
export interface CommandResultView {
  readonly endpointId: string
  readonly exitStatus: number
  readonly targetState: 'succeeded' | 'failed'
  readonly outputManifestDigest: string
  readonly truncated: boolean
  readonly completedAt: string
  readonly outputSummary?: CommandOutputSummary
  readonly output?: string
}
export interface CommandFailureView {
  readonly endpointId: string
  readonly reason: string
}
export interface CommandInvocationView {
  readonly skippedTargets?: readonly SkippedTarget[]
  readonly id: string
  readonly subcommand: ReadOnlyCommand
  readonly targetEndpointIds: readonly string[]
  readonly target?: { readonly kind: PackageKind; readonly identity: string }
  readonly results: readonly CommandResultView[]
  /** Devices where the command ended without a result. */
  readonly failures?: readonly CommandFailureView[]
  /** Only on creation: requested Macs the server left out. */
  readonly leftOut?: readonly LeftOutMac[]
}
export interface CommandPage { readonly items: readonly CommandInvocationView[]; readonly nextCursor?: string }
export interface CommandCreateInput {
	subcommand: ReadOnlyCommand
	targetEndpointIds?: string[]
	targetGroup?: { groupId: string; revision: number }
	target?: { kind: PackageKind; identity: string }
}

export type RetentionPolicyUpdateOutcome =
  | { readonly status: 'updated'; readonly result: RetentionPolicyUpdateResult }
  | { readonly status: 'failed'; readonly canonicalPolicy: RetentionPolicy | null }

export class OwnerApiError extends Error {
  readonly status: number | null
  readonly failure: ConsoleAPIError | null

  constructor(status: number | null = null, failure: ConsoleAPIError | null = null) {
    super('Owner API request failed')
    this.name = 'OwnerApiError'
    this.status = status
    this.failure = failure
  }
}

export interface OwnerApiClient {
  readonly ade: import('./features/fleet/ade-api').ADEAPI
  readonly adeProfiles: import('./features/ade-profiles/ade-profiles-api').ADEProfilesAPI
  readonly appsCatalogue: import('./features/mdm-apps-catalogue/apps-catalogue-api').AppsCatalogueAPI
  readonly appsLocations: import('./features/mdm-apps-locations/apps-locations-api').AppsLocationsAPI
  readonly availabilityBaseline: import('./features/system/availability-baseline-api').AvailabilityBaselineAPI
  readonly controlPlaneNodes: import('./features/system/nodes-api').ControlPlaneNodesAPI
  readonly packageDelivery: import('./features/mdm-package-delivery/package-delivery-api').PackageDeliveryAPI
  readonly setupProgress: import('./features/setup-progress/setup-progress-api').SetupProgressAPI
  readonly selfService: import('./features/mdm-package-catalogue/self-service-api').SelfServiceAPI
  readonly packageCatalogue: import('./features/mdm-package-catalogue/package-catalogue-api').PackageCatalogueAPI
  readonly auditStream: import('./features/audit-export/audit-stream-api').AuditStreamApiClient
	listCommands(before?: string): Promise<CommandPage>
	createCommand(request: CommandCreateInput): Promise<CommandInvocationView>
  listDevices(query?: ConsoleListInput, options?: ConsoleReadOptions): Promise<DeviceList>
  getDevice(deviceId: string, options?: ConsoleReadOptions): Promise<DeviceSummary>
  getDeviceFacts(deviceId: string): Promise<DeviceFacts>
  getMDMEnrolments(
    query?: MDMFleetEnrolmentListQuery, options?: ConsoleReadOptions,
  ): Promise<MDMFleetEnrolmentPage>
  getMDMEnrolment(enrolmentId: string, options: ConsoleReadOptions & { readonly view: 'eligibility'; readonly signal?: AbortSignal }): Promise<MDMFleetEnrolmentEligibility>
  getMDMEnrolment(enrolmentId: string, options?: ConsoleReadOptions & { readonly returnToServiceChoices?: true; readonly signal?: AbortSignal }): Promise<MDMFleetEnrolmentDetail>
  getMDMCommandHistory(enrolmentId: string, query?: { cursor: string } | { commandUuid: string }, options?: ConsoleReadOptions): Promise<MDMCommandHistoryPage>
  getMDMDeclarationDrift(cursor?: string): Promise<MDMDeclarationDriftPage>
  getMDMEnrolmentRebindRefusals(cursor?: string): Promise<MDMEnrolmentRebindRefusalPage>
  refreshMDMInventory(enrolmentId: string): Promise<string>
  cancelMDMCommands(enrolmentId: string, commandUuid?: string): Promise<number>
  issueMDMEnrolmentProfile(platform: MDMEnrolmentProfilePlatform): Promise<MDMEnrolmentProfileIssue>
  getMDMIssuedEnrolmentProfiles(): Promise<readonly MDMIssuedEnrolmentProfile[]>
  requestMDMRemoveManagement(enrolmentId: string, idempotencyKey: string): Promise<string>
  requestMDMACMEReplacement(enrolmentId: string, expectedIdentity: string, idempotencyKey: string): Promise<string>
  approveMDMEnrolmentReturn(enrolmentId: string, requestId: string): Promise<void>
  releaseMDMEnrolmentChannel(enrolmentId: string, idempotencyKey: string, options?: { readonly receiptOnly: true }): Promise<MDMEnrolmentChannelRelease>
  endMDMEnrolmentHold(issuanceId: string, idempotencyKey: string): Promise<MDMEnrolmentHoldEnd>
  retireMDMEnrolment(enrolmentId: string, idempotencyKey: string, options?: { readonly receiptOnly: true }): Promise<MDMEnrolmentRetirement>
  getMDMInactiveRetirementSettings(): Promise<MDMInactiveRetirementSettingsRead>
  updateMDMInactiveRetirementSettings(update: MDMInactiveRetirementSettingsUpdate): Promise<MDMInactiveRetirementSettingsRead>
  getMDMInactiveRetirementCandidates(): Promise<MDMInactiveRetirementCandidates>
  retireMDMInactiveEnrolments(enrolmentIds: readonly string[], idempotencyKey: string): Promise<MDMInactiveRetirementResult>
  getDeviceMDM(deviceId: string, options?: ConsoleReadOptions): Promise<MDMDeviceRead>
  getDeviceMDMIdentity(deviceId: string, options?: ConsoleReadOptions): Promise<MDMDeviceIdentity>
  rotateFileVaultKey(deviceChannelId: string): Promise<MDMFileVaultRotationReceipt>
  getMDMConfiguration(enrolmentId: string, options?: ConsoleReadOptions): Promise<MDMConfigurationData>
  getMDMGroupSettingOverlaps(query: MDMGroupSettingOverlapsQuery): Promise<GroupSettingOverlaps>
  getDeviceSecurityBaseline(deviceId: string): Promise<MDMSecurityBaselineRead>
  enableDeclarativeManagement(enrolmentId: string): Promise<void>
  syncDeclarativeManagement(enrolmentId: string, requestKey?: string): Promise<string>
  queueLostModeCommand(enrolmentId: string, command: MDMLostModeRequest, idempotencyKey: string): Promise<string>
  queueSettingsCommand(enrolmentId: string, request: MDMSettingsCommandRequest, idempotencyKey: string): Promise<string>
  queueDestructiveCommand(enrolmentId: string, request: MDMDestructiveRequest, idempotencyKey: string, signal?: AbortSignal): Promise<string>
  getMDMLocation(enrolmentId: string): Promise<MDMLocation | null>
  getMDMActivationLock(enrolmentId: string): Promise<MDMActivationLockStatus>
  enableServerActivationLock(enrolmentId: string, retryConfirmationId?: string): Promise<'enabled' | 'refused' | 'unknown'>
  /** A reveal on the session's shared step-up window (issue 1664). */
  revealActivationLockBypassCodeInWindow(enrolmentId: string, reasonCode: MDMSecretRevealReasonCode, source?: 'device' | 'server'): Promise<MDMActivationLockReveal>
  setActivationLockPolicy(enrolmentId: string, allowedWhileSupervised: boolean, idempotencyKey: string): Promise<string>
  /** A reveal on the session's shared step-up window (issue 1550 AC7). */
  revealFileVaultRecoveryKeyInWindow(deviceChannelId: string, reasonCode: MDMSecretRevealReasonCode, signal?: AbortSignal): Promise<MDMFileVaultRecoveryKeyReveal>
  reviewFileVaultAgentReveal(enrolmentId: string, credentialId: string, reasonCode: MDMSecretRevealReasonCode, signal: AbortSignal): Promise<MDMFileVaultAgentRevealReview>
  approveFileVaultAgentReveal(enrolmentId: string, reviewId: string, signal: AbortSignal): Promise<MDMFileVaultAgentRevealApproval>
  getMDMRecoveryLock(enrolmentId: string): Promise<MDMRecoveryLockStatus>
  requestMDMRecoveryLockChange(enrolmentId: string, change: MDMRecoveryLockChange, idempotencyKey: string): Promise<MDMRecoveryLockReceipt>
  revealMDMRecoveryLockPassword(enrolmentId: string, credentialId: string, reasonCode: MDMSecretRevealReasonCode): Promise<MDMRecoveryLockReveal>
  getMDMLocalAdminPolicies(): Promise<readonly MDMLocalAdminProfile[]>
  saveMDMLocalAdminPolicy(policy: MDMLocalAdminPolicySave): Promise<MDMLocalAdminProfile>
  getMDMLocalAdmin(enrolmentId: string): Promise<MDMLocalAdminStatus>
  requestMDMLocalAdminRotation(enrolmentId: string, idempotencyKey: string): Promise<MDMLocalAdminReceipt>
  revealMDMLocalAdminPassword(enrolmentId: string, credentialId: string, reasonCode: MDMSecretRevealReasonCode): Promise<MDMLocalAdminReveal>
  getMDMLinkSuggestions(query?: { deviceId: string } | { enrolmentId: string } | { cursor: string }): Promise<MDMLinkSuggestionPage>
  reviewMDMLink(link: MDMLinkSuggestion, agentDeviceId: string | null): Promise<MDMCorrelation>
	getUncorrelatedMDMEnrolments(): Promise<readonly MDMUncorrelatedEnrolment[]>
  retireDevices(deviceIds: readonly string[], idempotencyKey: string): Promise<DeviceRetirementResult>
  getHomebrewInventory(deviceId: string, query?: ConsoleListInput): Promise<HomebrewInventory>
  getHomebrewCompliance(deviceId: string): Promise<HomebrewCompliance>
  reviewHomebrewBreach(deviceId: string): Promise<HomebrewBreachReview>
  clearHomebrewBreach(deviceId: string, executionId: string, reason: string): Promise<void>
  getFleetDiagnosticsLevels(): Promise<DiagnosticsConfiguration>
  listDiagnosticsOverrides(groupAfter?: string, deviceAfter?: string): Promise<DiagnosticsOverridePage>
  getGroupDiagnosticsLevels(groupId: string): Promise<DiagnosticsConfiguration>
  getDeviceDiagnosticsLevels(deviceId: string): Promise<DiagnosticsConfiguration>
  setFleetDiagnosticsLevels(request: DiagnosticsLevelsRequest): Promise<void>
  setGroupDiagnosticsLevels(groupId: string, request: DiagnosticsLevelsRequest): Promise<void>
  setDeviceDiagnosticsLevels(deviceId: string, request: DiagnosticsLevelsRequest): Promise<void>
  clearFleetDiagnosticsLevels(): Promise<void>
  clearGroupDiagnosticsLevels(groupId: string): Promise<void>
  clearDeviceDiagnosticsLevels(deviceId: string): Promise<void>
  getHomebrewInventoryHistory(deviceId: string, query?: ConsoleListInput): Promise<HomebrewInventoryHistory>
  getHomebrewInventoryHistoryDiff(deviceId: string, fromObservationId: string, toObservationId: string, query?: ConsoleListInput): Promise<HomebrewInventoryHistoryDiff>
  getPackageCurrentDevices(kind: PackageKind, identity: string, query?: ConsoleListInput): Promise<PackageCurrentDevicePage>
  getPackageHistory(kind: PackageKind, identity: string, query?: ConsoleListInput): Promise<PackageHistoryEventPage>
  getFleetPackages(kind: PackageKind, search?: string, outdatedOnly?: boolean, license?: string | null, hideDependencies?: boolean, includeVersionSummaries?: boolean): Promise<FleetPackagePage>
  getFleetPackage(kind: PackageKind, identity: string, outdatedOnly?: boolean): Promise<FleetPackageDetail>
	listObservedTaps(): Promise<ObservedTapPage>
	getLicenseRollups(): Promise<LicenseRollupPage>
	getFleetDashboard(options?: ConsoleReadOptions): Promise<FleetDashboard>
  getInvalidDeclarations(offset: number, signal: AbortSignal): Promise<InvalidDeclarationPage>
  getHomebrewComplianceHistory(deviceId: string, query?: ConsoleListInput): Promise<HomebrewComplianceHistory>
  getDeviceTimeline(deviceId: string, query?: ConsoleListInput): Promise<DeviceTimeline>
  getPackageAdoption(deviceId: string): Promise<PackageAdoptionPage>
  getPolicy(): Promise<PolicyView>
  activatePolicy(request: PolicyActivationRequest): Promise<PolicyActivationResult>
  getOIDCConnection(): Promise<OIDCConnectionView>
  getAdmissionQuota(): Promise<AdmissionQuotaView>
  getRetentionPolicy(): Promise<RetentionPolicyView>
  getRetentionPreview(): Promise<RetentionPreview>
  getMaintenanceHealth(options?: ConsoleReadOptions): Promise<MaintenanceHealthView>
  updateRetentionPolicy(request: RetentionPolicyUpdateRequest): Promise<RetentionPolicyUpdateResult>
}

export interface ConsoleListQuery {
  readonly search?: string
  readonly sort?: string
  readonly direction?: 'asc' | 'desc'
  readonly cursor?: string
  readonly filters?: Readonly<Record<string, string>>
}

type ConsoleListInput = ConsoleListQuery | string

export type DeviceWorkspaceReadState = 'ready' | 'absent' | 'failed'

export interface DeviceWorkspace {
  readonly device: DeviceSummary
  readonly inventory: HomebrewInventory | null
  readonly inventoryState: DeviceWorkspaceReadState
  readonly compliance: HomebrewCompliance | null
  readonly complianceState: Exclude<DeviceWorkspaceReadState, 'absent'>
  readonly complianceFailureStatus: number | null
  readonly inventoryHistory: HomebrewInventoryHistory | null
  readonly inventoryHistoryState: Exclude<DeviceWorkspaceReadState, 'absent'>
  readonly complianceHistory: HomebrewComplianceHistory | null
  readonly complianceHistoryState: Exclude<DeviceWorkspaceReadState, 'absent'>
  readonly timeline: DeviceTimeline | null
  readonly timelineState: Exclude<DeviceWorkspaceReadState, 'absent'>
}

export async function loadDeviceWorkspace(
  client: Pick<OwnerApiClient, 'getDevice' | 'getHomebrewInventory' | 'getHomebrewCompliance' | 'getHomebrewInventoryHistory' | 'getHomebrewComplianceHistory' | 'getDeviceTimeline'>,
  deviceId: string,
): Promise<DeviceWorkspace> {
  const device = await client.getDevice(deviceId)
  const [inventory, compliance, inventoryHistory, complianceHistory, timeline] = await Promise.allSettled([
    client.getHomebrewInventory(deviceId),
    client.getHomebrewCompliance(deviceId),
    client.getHomebrewInventoryHistory(deviceId),
    client.getHomebrewComplianceHistory(deviceId),
    client.getDeviceTimeline(deviceId),
  ])
  const inventoryAbsent = inventory.status === 'rejected'
    && inventory.reason instanceof OwnerApiError
    && inventory.reason.status === 404
  return {
    device,
    inventory: inventory.status === 'fulfilled' ? inventory.value : null,
    inventoryState: inventory.status === 'fulfilled' ? 'ready' : inventoryAbsent ? 'absent' : 'failed',
    compliance: compliance.status === 'fulfilled' ? compliance.value : null,
    complianceState: compliance.status === 'fulfilled' ? 'ready' : 'failed',
    complianceFailureStatus: compliance.status === 'rejected' && compliance.reason instanceof OwnerApiError ? compliance.reason.status : null,
    inventoryHistory: inventoryHistory.status === 'fulfilled' ? inventoryHistory.value : null,
    inventoryHistoryState: inventoryHistory.status === 'fulfilled' ? 'ready' : 'failed',
    complianceHistory: complianceHistory.status === 'fulfilled' ? complianceHistory.value : null,
    complianceHistoryState: complianceHistory.status === 'fulfilled' ? 'ready' : 'failed',
    timeline: timeline.status === 'fulfilled' ? timeline.value : null,
    timelineState: timeline.status === 'fulfilled' ? 'ready' : 'failed',
  }
}

export async function reconcileRetentionPolicyUpdate(
  client: OwnerApiClient,
  request: RetentionPolicyUpdateRequest,
): Promise<RetentionPolicyUpdateOutcome> {
  try {
    return { status: 'updated', result: await client.updateRetentionPolicy(request) }
  } catch {
    try {
      const view = await client.getRetentionPolicy()
      return { status: 'failed', canonicalPolicy: view.policy }
    } catch {
      return { status: 'failed', canonicalPolicy: null }
    }
  }
}

type FetchFunction = typeof fetch

// The daemon's own report of whether it started its runtime surfaces. It is
// deliberately NOT synthesized from liveness, polling or a socket pathname —
// see internal/ownerread/service.go.
export interface RuntimeSurfaceStatus {
  readonly state: string
  readonly reportedAt: string
  readonly updatedAt: string
}

function isRuntimeSurfaceStatus(value: unknown): value is RuntimeSurfaceStatus {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const record = value as Record<string, unknown>
  const keys = Object.keys(record)
  return keys.length === 3 &&
    keys.every((key) => key === 'state' || key === 'reportedAt' || key === 'updatedAt') &&
    typeof record.state === 'string' && record.state !== '' &&
    isTimestamp(record.reportedAt) && isTimestamp(record.updatedAt)
}

export interface OwnerApiOptions {
  readonly fetch?: FetchFunction
  readonly cookies?: () => string
  readonly idempotencyKey?: () => string
  readonly onUnauthenticated?: () => void
}

const returnToServiceChoicesPreference = 'return-to-service-choices'

interface RequestOptions {
  readonly background?: boolean
  readonly prefer?: typeof returnToServiceChoicesPreference
  readonly method?: 'GET' | 'POST' | 'PUT' | 'DELETE'
  readonly body?: unknown
  readonly idempotencyKey?: string
  readonly expectedStatus?: number
  readonly emptyResponse?: boolean
	readonly suppressIdempotencyKey?: boolean
  readonly signal?: AbortSignal
  // binaryBody is sent as application/octet-stream instead of a JSON body.
  readonly binaryBody?: Blob
  // The browser supplies the boundary when sending FormData.
  readonly multipartBody?: FormData
  // acceptStatuses replaces expectedStatus when a route answers with more than one success status.
  readonly acceptStatuses?: readonly number[]
  readonly blobResponse?: boolean
}

import { createADEAPI, parseADEPage, parseADEDetail } from './features/fleet/ade-api.ts'
import { createADEProfilesAPI } from './features/ade-profiles/ade-profiles-api.ts'
import { createAppsCatalogueAPI, parseAppsCatalogueRead } from './features/mdm-apps-catalogue/apps-catalogue-api.ts'
import { createAppsLocationsAPI } from './features/mdm-apps-locations/apps-locations-api.ts'
import { createAvailabilityBaselineAPI } from './features/system/availability-baseline-api.ts'
import { createControlPlaneNodesAPI } from './features/system/nodes-api.ts'
import { createPackageDeliveryAPI } from './features/mdm-package-delivery/package-delivery-api.ts'
import { createSetupProgressAPI } from './features/setup-progress/setup-progress-api.ts'
import { createPackageCatalogueAPI } from './features/mdm-package-catalogue/package-catalogue-api.ts'
import { createSelfServiceAPI } from './features/mdm-package-catalogue/self-service-api.ts'
import { createAuditStreamAPI, parseAuditStream } from './features/audit-export/audit-stream-api.ts'
import { readCSRFCookie } from './lib/csrf-cookie.ts'

export function createOwnerApiClient(options: OwnerApiOptions = {}): OwnerApiClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  const idempotencyKey = options.idempotencyKey ?? (() => crypto.randomUUID())
  const onUnauthenticated = options.onUnauthenticated ?? reportUnauthenticated

  async function request<T>(path: string, requestOptions: RequestOptions = {}, parse?: (value: unknown) => T): Promise<T> {
    const csrfToken = readCSRFCookie(cookies())
    if (csrfToken === null) {
      onUnauthenticated()
      throw new OwnerApiError(httpUnauthorized, ConsoleAPIError.fromHTTPStatus(httpUnauthorized))
    }

    const method = requestOptions.method ?? 'GET'
    const headers = new Headers({
      'X-CSRF-Token': csrfToken,
      ...(method === 'GET' ? consolePollHeaders(requestOptions.background) : {}),
      ...(requestOptions.prefer === undefined ? {} : { Prefer: requestOptions.prefer }),
    })
    if ((method === 'POST' || method === 'PUT') && requestOptions.multipartBody === undefined) {
      headers.set('Content-Type', requestOptions.binaryBody === undefined ? 'application/json' : 'application/octet-stream')
    }
    if (method === 'POST' && requestOptions.suppressIdempotencyKey !== true) {
      headers.set('Idempotency-Key', requestOptions.idempotencyKey ?? idempotencyKey())
    }

    let response: Response
    try {
      response = await requestFetch(path, {
        method,
        headers,
        credentials: 'same-origin',
        redirect: 'error',
        body: method === 'POST' || method === 'PUT' ? requestOptions.multipartBody ?? requestOptions.binaryBody ?? JSON.stringify(requestOptions.body) : undefined,
        ...(requestOptions.signal === undefined ? {} : { signal: requestOptions.signal }),
      })
    } catch (error) {
      const failure = ConsoleAPIError.fromTransportFailure(error)
      if (failure === null) throw error
      throw new OwnerApiError(null, failure)
    }
    if (!(requestOptions.acceptStatuses ?? [requestOptions.expectedStatus ?? 200]).includes(response.status)) {
      if (response.status === httpUnauthorized) onUnauthenticated()
      throw new OwnerApiError(response.status, await ConsoleAPIError.fromHTTPResponse(response))
    }
    if (requestOptions.emptyResponse) {
      return undefined as T
    }
    if (requestOptions.blobResponse) {
      return await response.blob() as T
    }

    try {
      const value: unknown = await response.json()
      return parse === undefined ? value as T : parse(value)
    } catch {
      throw parse === undefined
        ? new OwnerApiError(null, ConsoleAPIError.invalidResponse(response.headers.get('X-Request-ID')))
        : ConsoleAPIError.invalidResponse(response.headers.get('X-Request-ID'))
    }
  }

  function getMDMEnrolment(enrolmentId: string, options: ConsoleReadOptions & { readonly view: 'eligibility'; readonly signal?: AbortSignal }): Promise<MDMFleetEnrolmentEligibility>
  function getMDMEnrolment(enrolmentId: string, options?: ConsoleReadOptions & { readonly returnToServiceChoices?: true; readonly signal?: AbortSignal }): Promise<MDMFleetEnrolmentDetail>
  function getMDMEnrolment(
    enrolmentId: string,
    options?: ConsoleReadOptions & { readonly view?: 'eligibility'; readonly returnToServiceChoices?: true; readonly signal?: AbortSignal },
  ): Promise<MDMFleetEnrolmentDetail | MDMFleetEnrolmentEligibility> {
    if (options?.view === 'eligibility') {
      return request<MDMFleetEnrolmentEligibility>(
        `/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}?view=eligibility`,
        { background: options?.background, signal: options?.signal },
        (value) => parseMDMFleetEnrolmentEligibility(value, enrolmentId),
      )
    }
    const choiceRead = options?.returnToServiceChoices === true
    return request<MDMFleetEnrolmentDetail>(
      `/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}`,
      choiceRead ? { prefer: returnToServiceChoicesPreference, signal: options?.signal } : { background: options?.background, signal: options?.signal },
      (value) => parseMDMFleetEnrolmentDetail(value, enrolmentId, choiceRead),
    )
  }

  return {
    ade: createADEAPI(
      path => request(path),
      path => request(path, { method: 'POST', body: {}, expectedStatus: 204, emptyResponse: true, suppressIdempotencyKey: true }),
      (path, body) => request<void>(path, { method: 'POST', body, expectedStatus: 204, emptyResponse: true, suppressIdempotencyKey: true }),
      (path, body, empty, recover) => request(path, { method: 'POST', body, expectedStatus: empty ? 204 : 200, emptyResponse: empty, suppressIdempotencyKey: recover }),
    ),
    // ADE profile writes reject an Idempotency-Key. Each operation supplies
    // its exact success status. Retirement has no response body.
    adeProfiles: createADEProfilesAPI(
      path => request(path),
      (path, body, expectedStatus) => request(path, { method: 'POST', body, expectedStatus, suppressIdempotencyKey: true }),
      path => request<void>(path, { method: 'POST', body: {}, expectedStatus: 204, emptyResponse: true, suppressIdempotencyKey: true }),
    ),
    availabilityBaseline: createAvailabilityBaselineAPI(path => request(path)),
    controlPlaneNodes: createControlPlaneNodesAPI(path => request(path)),
    appsCatalogue: createAppsCatalogueAPI(
      path => request(path),
      (path, body, status) => request(path, { method: 'PUT', body, expectedStatus: status ?? 204, emptyResponse: status === undefined }),
      (path, body, expectedStatus) => request(path, { method: 'POST', body, expectedStatus, suppressIdempotencyKey: true }),
    ),
    // A 404 on read means this server does not route location registration. The
    // registration is idempotent by its token, so no Idempotency-Key is sent.
    appsLocations: createAppsLocationsAPI(
      async path => {
        try {
          return await request(path)
        } catch (error) {
          if (error instanceof OwnerApiError && error.status === 404) return null
          throw error
        }
      },
      (path, body) => request(path, { method: 'POST', body, suppressIdempotencyKey: true }),
    ),
    // The continuous audit log destination. Every call goes through request, so
    // the owner client's CSRF handling, error mapping and step-up apply to it; a
    // 404 on read means no destination is configured. The routes reject an
    // Idempotency-Key, so none is sent.
    auditStream: createAuditStreamAPI({
      read: async (path, signal, options) => {
        try {
          return await request(path, { signal, background: options?.background === true }, parseAuditStream)
        } catch (error) {
          if (error instanceof OwnerApiError && error.status === 404) return null
          throw error
        }
      },
      send: (method, path, body) =>
        request(path, { method, ...(body === undefined ? {} : { body }), suppressIdempotencyKey: true }, parseAuditStream),
      remove: async (path) => {
        await request<void>(path, { method: 'DELETE', expectedStatus: 204, emptyResponse: true })
      },
    }),
    // A 404 means the identifier has no Mac enrolment, so it has no setup tasks.
    setupProgress: createSetupProgressAPI(async (path: string) => {
      try {
        return await request<unknown>(path)
      } catch (error) {
        if (error instanceof OwnerApiError && error.status === 404) return null
        throw error
      }
    }),
    // The generic delivery route: the caller's key, reused on retry of one submission.
    packageDelivery: createPackageDeliveryAPI({
      read: (path: string) => request(path),
      submit: (path: string, body: unknown, key: string) => request(path, { method: 'POST', body, expectedStatus: 202, idempotencyKey: key }),
    }),
    // Catalogue mutations are idempotent by their content and refuse an Idempotency-Key.
    selfService: createSelfServiceAPI({
      read: (path, signal, options) => request(path, { signal, background: options?.background }),
      submit: (path: string, body: unknown, statuses: readonly number[]) => request(path, { method: 'POST', body, acceptStatuses: statuses, suppressIdempotencyKey: true }),
    }),
    packageCatalogue: createPackageCatalogueAPI({
      read: (path: string) => request(path),
      readBlob: (path: string) => request<Blob>(path, { blobResponse: true }),
      submit: (path: string, body: unknown, statuses: readonly number[]) => request(path, { method: 'POST', body, acceptStatuses: statuses, suppressIdempotencyKey: true }),
      upload: (path: string, body: Blob, statuses: readonly number[]) => request(path, { method: 'POST', binaryBody: body, acceptStatuses: statuses, suppressIdempotencyKey: true }),
      multipart: (path: string, body: FormData, statuses: readonly number[]) => request(path, { method: 'POST', multipartBody: body, acceptStatuses: statuses, suppressIdempotencyKey: true }),
    }),
	listCommands(before) { return request<CommandPage>(before === undefined ? '/api/v1/commands' : `/api/v1/commands?before=${encodeURIComponent(before)}`, {}, parseCommandPage) },
	createCommand(command) { return request<CommandInvocationView>('/api/v1/commands', { method: 'POST', body: command, expectedStatus: 201, suppressIdempotencyKey: true }, parseCommandInvocation) },
    listDevices(query, options) {
      return request<DeviceList>(typeof query === 'string'
        ? query === ''
          ? '/api/v1/devices'
          : `/api/v1/devices?cursor=${encodeURIComponent(query)}`
        : consoleListPath('/api/v1/devices', query), { background: options?.background }, parseDeviceList)
    },
    getDevice(deviceId, options) {
      return request<DeviceSummary>(`/api/v1/devices/${encodeURIComponent(deviceId)}`, { background: options?.background }, (value) => bindDeviceSummary(value, deviceId))
    },
    getDeviceFacts(deviceId) {
      return request<DeviceFacts>(`/api/v1/devices/${encodeURIComponent(deviceId)}/facts`, {}, (value) => parseDeviceFacts(value, deviceId))
    },
    getDeviceSecurityBaseline(deviceId) {
      return request<MDMSecurityBaselineRead>(`/api/v1/devices/${encodeURIComponent(deviceId)}/mdm/security-baseline`, {}, (value) => parseMDMSecurityBaselineRead(value, deviceId))
    },
    getMDMEnrolments(query, options) {
      const parameters = new URLSearchParams()
      if (query?.search) parameters.set('search', query.search)
      if (query?.state !== undefined && query.state !== 'active')
        parameters.set('state', query.state)
      if (query?.cursor !== undefined) parameters.set('cursor', query.cursor)
      const search = parameters.toString()
      return request<MDMFleetEnrolmentPage>(
        '/api/v1/mdm/enrolments' + (search === '' ? '' : '?' + search),
        { background: options?.background },
        (value) => parseMDMFleetEnrolments(value, query?.state ?? 'active'),
      )
    },
    getMDMDeclarationDrift(cursor) {
      return request<MDMDeclarationDriftPage>(
        '/api/v1/mdm/declaration-drift' + (cursor === undefined ? '' : `?cursor=${encodeURIComponent(cursor)}`),
        {},
        (value) => parseMDMDeclarationDrift(value, cursor),
      )
    },
    getMDMEnrolmentRebindRefusals(cursor) {
      return request<MDMEnrolmentRebindRefusalPage>(
        '/api/v1/mdm/enrolment-rebind-refusals' + (cursor === undefined ? '' : `?cursor=${encodeURIComponent(cursor)}`),
        {},
        (value) => parseMDMEnrolmentRebindRefusals(value, cursor),
      )
    },
    getMDMEnrolment,
    getMDMCommandHistory(enrolmentId, query, options) {
      const search = query === undefined ? '' : `?${new URLSearchParams(query)}`
      return request<MDMCommandHistoryPage>(
        `/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/commands${search}`,
        { background: options?.background },
        (value) => parseMDMCommandHistory(value, query),
      )
    },
    refreshMDMInventory(enrolmentId) {
      return request(
        '/api/v1/mdm/inventory-queries',
        {
          method: 'POST',
          expectedStatus: 202,
          body: { enrolmentId, requestType: 'RefreshInventory' },
        },
        parseMDMInventoryDelivery,
      )
    },
    cancelMDMCommands(enrolmentId, commandUuid) {
      const queue = `/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/commands`
      const path = commandUuid === undefined
        ? `${queue}/cancel-pending`
        : `${queue}/${encodeURIComponent(commandUuid)}/cancel`
      return request(path, { method: 'POST', body: {}, suppressIdempotencyKey: true }, (value) => parseMDMCommandCancellation(value, commandUuid !== undefined))
    },
    issueMDMEnrolmentProfile(platform) {
      return request<MDMEnrolmentProfileIssue>(
        '/api/v1/mdm/enrolment-profiles',
        { method: 'POST', body: { platform }, expectedStatus: 201 },
        (value) => parseMDMEnrolmentProfileIssue(value, platform),
      )
    },
    getMDMIssuedEnrolmentProfiles() {
      return request<readonly MDMIssuedEnrolmentProfile[]>(
        '/api/v1/mdm/enrolment-profiles',
        {},
        parseMDMIssuedEnrolmentProfiles,
      )
    },
    requestMDMRemoveManagement(enrolmentId, key) {
      return request(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/remote-operations`, {
        method: 'POST', body: { command: 'RemoveManagement' }, idempotencyKey: key, expectedStatus: 202,
      }, (value) => parseMDMRemoveManagementReceipt(value, enrolmentId))
    },
    requestMDMACMEReplacement(enrolmentId, expectedIdentity, lifecycleIdempotencyKey) {
      if (!isCanonicalUUID(enrolmentId) || !isACMEReplacementRevision(expectedIdentity) || !isLifecycleIdempotencyKey(lifecycleIdempotencyKey)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request(
        '/api/v1/mdm/enrolment-identity-renewals',
        { method: 'POST', body: { enrolmentId, expectedIdentity, targetProtocol: 'acme' }, idempotencyKey: lifecycleIdempotencyKey },
        parseMDMACMEReplacementReceipt,
      )
    },
    approveMDMEnrolmentReturn(enrolmentId, requestId) {
      if (!isCanonicalUUID(enrolmentId) || !isCanonicalUUID(requestId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<void>(`/api/v1/mdm/enrolment-rebind-requests/${requestId}/approve`,
        { method: 'POST', body: { enrolmentId }, idempotencyKey: requestId },
        (value) => parseMDMEnrolmentReturnApproval(value, requestId))
    },
    releaseMDMEnrolmentChannel(enrolmentId, lifecycleIdempotencyKey, options) {
      if (!isCanonicalUUID(enrolmentId) || !isLifecycleIdempotencyKey(lifecycleIdempotencyKey)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMEnrolmentChannelRelease>(
        '/api/v1/mdm/enrolment-channel-releases',
        { method: 'POST', body: { enrolmentId, ...(options?.receiptOnly ? { receiptOnly: true } : {}) }, idempotencyKey: lifecycleIdempotencyKey },
        (value) => parseMDMEnrolmentChannelRelease(value, enrolmentId),
      )
    },
    endMDMEnrolmentHold(issuanceId, lifecycleIdempotencyKey) {
      if (!isCanonicalUUID(issuanceId) || !isLifecycleIdempotencyKey(lifecycleIdempotencyKey)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMEnrolmentHoldEnd>(
        '/api/v1/mdm/enrolment-hold-ends',
        { method: 'POST', body: { issuanceId }, idempotencyKey: lifecycleIdempotencyKey },
        (value) => parseMDMEnrolmentHoldEnd(value, issuanceId),
      )
    },
    retireMDMEnrolment(enrolmentId, lifecycleIdempotencyKey, options) {
      if (!isCanonicalUUID(enrolmentId) || !isLifecycleIdempotencyKey(lifecycleIdempotencyKey)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMEnrolmentRetirement>(
        '/api/v1/mdm/enrolment-retirements',
        { method: 'POST', body: { enrolmentId, ...(options?.receiptOnly ? { receiptOnly: true } : {}) }, idempotencyKey: lifecycleIdempotencyKey },
        (value) => parseMDMEnrolmentRetirement(value, enrolmentId),
      )
    },
    getMDMInactiveRetirementSettings() {
      return request<MDMInactiveRetirementSettingsRead>('/api/v1/mdm/inactive-retirement/settings', {}, parseMDMInactiveRetirementSettings)
    },
    updateMDMInactiveRetirementSettings(update) {
      return request<MDMInactiveRetirementSettingsRead>(
        '/api/v1/mdm/inactive-retirement/settings',
        { method: 'PUT', body: { thresholdDays: update.thresholdDays, excludedGroupIds: update.excludedGroupIds, expectedRevision: update.expectedRevision } },
        parseMDMInactiveRetirementSettings,
      )
    },
    getMDMInactiveRetirementCandidates() {
      return request<MDMInactiveRetirementCandidates>('/api/v1/mdm/inactive-retirement/candidates', {}, parseMDMInactiveRetirementCandidates)
    },
    retireMDMInactiveEnrolments(enrolmentIds, retirementIdempotencyKey) {
      if (enrolmentIds.length < 1 || !enrolmentIds.every(isCanonicalUUID) || !isLifecycleIdempotencyKey(retirementIdempotencyKey)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMInactiveRetirementResult>(
        '/api/v1/mdm/inactive-retirement/retirements',
        { method: 'POST', body: { enrolmentIds }, idempotencyKey: retirementIdempotencyKey },
        (value) => parseMDMInactiveRetirementResult(value, enrolmentIds),
      )
    },
    getDeviceMDM(deviceId, options) {
      return request<MDMDeviceRead>(`/api/v1/devices/${encodeURIComponent(deviceId)}/mdm`, { background: options?.background }, (value) => parseMDMDeviceRead(value, deviceId))
    },
    getDeviceMDMIdentity(deviceId, options) {
      return request<MDMDeviceIdentity>(`/api/v1/devices/${encodeURIComponent(deviceId)}/mdm?view=identity`, { background: options?.background }, (value) => parseMDMDeviceIdentity(value, deviceId))
    },
    rotateFileVaultKey(deviceChannelId) {
      if (deviceChannelId.length === 0 || deviceChannelId.length > 255) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMFileVaultRotationReceipt>(`/api/v1/mdm/filevault/devices/${encodeURIComponent(deviceChannelId)}/recovery-key/rotations`, { method: 'POST', body: {}, expectedStatus: 202, suppressIdempotencyKey: true }, (value) => parseFileVaultRotationReceipt(value, deviceChannelId))
    },
    getMDMConfiguration(enrolmentId, options) {
      if (!isCanonicalUUID(enrolmentId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMConfigurationData>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/configuration`, { background: options?.background }, (value) => {
        const configuration = parseMDMConfiguration(value)
        if (configuration.enrolmentId !== enrolmentId) throw ConsoleAPIError.invalidResponse()
        return configuration
      })
    },
    getMDMGroupSettingOverlaps(query) {
      const params = new URLSearchParams()
      if ('layerAssignmentId' in query) {
        if (!isCanonicalUUID(query.layerAssignmentId)) return Promise.reject(ConsoleAPIError.invalidResponse())
        params.set('layerAssignmentId', query.layerAssignmentId)
      } else {
        const ids = [query.sourceId, ...query.include, ...query.exclude]
        if (query.include.length === 0 || !ids.every(isCanonicalUUID)) return Promise.reject(ConsoleAPIError.invalidResponse())
        params.set('kind', query.kind)
        params.set('sourceId', query.sourceId)
        for (const group of query.include) params.append('groupId', group)
        for (const group of query.exclude) params.append('excludeGroupId', group)
      }
      return request<GroupSettingOverlaps>(`/api/v1/mdm/group-setting-overlaps?${params.toString()}`, {}, parseGroupSettingOverlaps)
    },
    async enableDeclarativeManagement(enrolmentId) {
      await request<void>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/declarative-management`, {
        method: 'POST', body: { acknowledgeIrreversible: true }, expectedStatus: 202, emptyResponse: true,
      })
    },
    syncDeclarativeManagement(enrolmentId, requestKey) {
      // A 202 confirms only with a receipt for this exact enrolment; anything
      // else is an unknown outcome, never a confirmation.
      return request<string>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/declarative-management/sync`, {
        method: 'POST', body: {}, expectedStatus: 202, idempotencyKey: requestKey,
      }, (value) => parseMDMDeclarativeSyncReceipt(value, enrolmentId))
    },
    async queueLostModeCommand(enrolmentId, command, lostModeIdempotencyKey) {
      if (!isCanonicalUUID(enrolmentId)) throw ConsoleAPIError.invalidResponse()
      return request<string>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/lost-mode`, {
        method: 'POST', body: command, expectedStatus: 202, idempotencyKey: lostModeIdempotencyKey,
      }, (value) => parseMDMLostModeReceipt(value, enrolmentId, command.command))
    },
    async queueSettingsCommand(enrolmentId, settingsRequest, settingsIdempotencyKey) {
      if (!isCanonicalUUID(enrolmentId) || ('expectedDeviceId' in settingsRequest && !isCanonicalUUID(settingsRequest.expectedDeviceId))) throw ConsoleAPIError.invalidResponse()
      return request<string>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/settings-commands`, {
        method: 'POST', body: settingsRequest, expectedStatus: 202, idempotencyKey: settingsIdempotencyKey,
      }, (value) => parseMDMSettingsCommandReceipt(value, enrolmentId, settingsRequest.command, settingsRequest.command === 'Settings' ? settingsRequest.item : null))
    },
    async queueDestructiveCommand(enrolmentId, destructiveRequest, destructiveIdempotencyKey, signal) {
      if (!isCanonicalUUID(enrolmentId) || (destructiveRequest.returnToService !== undefined && !isCanonicalUUID(destructiveRequest.returnToService.wifiProfileId))) throw ConsoleAPIError.invalidResponse()
      return request<string>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/destructive-commands`, {
        method: 'POST', body: destructiveRequest, expectedStatus: 202, idempotencyKey: destructiveIdempotencyKey, signal,
      }, (value) => parseMDMDestructiveReceipt(value, enrolmentId, destructiveRequest.command))
    },
    getMDMLocation(enrolmentId) {
      if (!isCanonicalUUID(enrolmentId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMLocation | null>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/location`, {}, parseMDMLocationRead)
    },
    getMDMActivationLock(enrolmentId) {
      if (!isCanonicalUUID(enrolmentId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMActivationLockStatus>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/activation-lock`, {}, (value) => parseMDMActivationLockStatus(value, enrolmentId))
    },
    enableServerActivationLock(enrolmentId, retryConfirmationId) {
      if (!isCanonicalUUID(enrolmentId) || (retryConfirmationId !== undefined && !isCanonicalUUID(retryConfirmationId))) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<'enabled' | 'refused' | 'unknown'>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/activation-lock/server-bypass-code`, {
        method: 'POST', body: { confirmed: true, retryConfirmationId }, suppressIdempotencyKey: true,
      }, (value) => {
        if (value !== 'enabled' && value !== 'refused' && value !== 'unknown') throw ConsoleAPIError.invalidResponse()
        return value
      })
    },
    // The reveal routes refuse an Idempotency-Key: every reveal on the
    // step-up window is its own audited reveal.
    revealActivationLockBypassCodeInWindow(enrolmentId, reasonCode, source = 'device') {
      if (!isCanonicalUUID(enrolmentId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMActivationLockReveal>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/activation-lock/${source === 'server' ? 'server-bypass-code' : 'bypass-code'}/reveal`, {
        method: 'POST', body: { reasonCode }, suppressIdempotencyKey: true,
      }, (value) => parseMDMActivationLockReveal(value, enrolmentId))
    },
    // The FileVault reveal routes refuse an Idempotency-Key and a query
    // string; every reveal on the step-up window reads the current key only.
    revealFileVaultRecoveryKeyInWindow(deviceChannelId, reasonCode, signal) {
      if (!validFileVaultRevealLocator(deviceChannelId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMFileVaultRecoveryKeyReveal>(`/api/v1/mdm/filevault/devices/${encodeURIComponent(deviceChannelId)}/recovery-key/reveal`, {
        method: 'POST', body: { reasonCode }, suppressIdempotencyKey: true, signal,
      }, (value) => parseMDMFileVaultRecoveryKeyReveal(value, deviceChannelId))
    },
    reviewFileVaultAgentReveal(enrolmentId, credentialId, reasonCode, signal) {
      if (!isCanonicalUUID(enrolmentId) || !isCanonicalUUID(credentialId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMFileVaultAgentRevealReview>(`/api/v1/mdm/enrolments/${enrolmentId}/filevault/reveal-approval`, {
        method: 'POST', body: { action: 'review', credentialId, reasonCode }, suppressIdempotencyKey: true, signal,
      }, (value) => parseMDMFileVaultAgentRevealReview(value, enrolmentId, credentialId, reasonCode))
    },
    approveFileVaultAgentReveal(enrolmentId, reviewId, signal) {
      if (!isCanonicalUUID(enrolmentId) || !isCanonicalUUID(reviewId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMFileVaultAgentRevealApproval>(`/api/v1/mdm/enrolments/${enrolmentId}/filevault/reveal-approval`, {
        method: 'POST', body: { action: 'approve', reviewId }, expectedStatus: 201, suppressIdempotencyKey: true, signal,
      }, (value) => {
        const approval = fileVaultApprovalRecord(value, ['approvalId', 'expiresAt'])
        if (!isCanonicalUUID(approval.approvalId) || approval.approvalId === reviewId || !isUTCTimestamp(approval.expiresAt)) throw ConsoleAPIError.invalidResponse()
        return approval as unknown as MDMFileVaultAgentRevealApproval
      })
    },
    async setActivationLockPolicy(enrolmentId, allowedWhileSupervised, policyIdempotencyKey) {
      if (!isCanonicalUUID(enrolmentId)) throw ConsoleAPIError.invalidResponse()
      return request<string>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/activation-lock/policy`, {
        method: 'POST', body: { allowedWhileSupervised }, expectedStatus: 202, idempotencyKey: policyIdempotencyKey,
      }, (value) => parseMDMActivationLockPolicyReceipt(value, enrolmentId, allowedWhileSupervised))
    },
    getMDMRecoveryLock(enrolmentId) {
      if (!isCanonicalUUID(enrolmentId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMRecoveryLockStatus>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/recovery-lock`, {}, (value) => parseMDMRecoveryLockStatus(value, enrolmentId))
    },
    // A change needs an Idempotency-Key and answers 202; the server generates
    // every password, so the request never carries one.
    requestMDMRecoveryLockChange(enrolmentId, change, changeIdempotencyKey) {
      if (!isCanonicalUUID(enrolmentId) || ('credentialId' in change && !isCanonicalUUID(change.credentialId))) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMRecoveryLockReceipt>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/recovery-lock/changes`, {
        method: 'POST', body: change, expectedStatus: 202, idempotencyKey: changeIdempotencyKey,
      }, (value) => parseMDMRecoveryLockReceipt(value, enrolmentId, change))
    },
    // The reveal route refuses an Idempotency-Key.
    revealMDMRecoveryLockPassword(enrolmentId, credentialId, reasonCode) {
      if (!isCanonicalUUID(enrolmentId) || !isCanonicalUUID(credentialId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMRecoveryLockReveal>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/recovery-lock/reveal`, {
        method: 'POST', body: { credentialId, reasonCode }, suppressIdempotencyKey: true,
      }, (value) => parseMDMRecoveryLockReveal(value, enrolmentId, credentialId))
    },
    getMDMLocalAdminPolicies() {
      return request<readonly MDMLocalAdminProfile[]>('/api/v1/mdm/ade-local-admin-policies', {}, parseMDMLocalAdminPolicies)
    },
    // Saving replaces the profile's policy from the revision it was read at;
    // the route refuses an Idempotency-Key and a stale revision (409).
    saveMDMLocalAdminPolicy(policy) {
      return request<MDMLocalAdminProfile>('/api/v1/mdm/ade-local-admin-policies', {
        method: 'POST', body: policy, suppressIdempotencyKey: true,
      }, (value) => parseMDMLocalAdminSaved(value, policy))
    },
    getMDMLocalAdmin(enrolmentId) {
      if (!isCanonicalUUID(enrolmentId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMLocalAdminStatus>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/local-admin`, {}, (value) => parseMDMLocalAdminStatus(value, enrolmentId))
    },
    // The server generates the new password; the request carries none.
    requestMDMLocalAdminRotation(enrolmentId, rotationIdempotencyKey) {
      if (!isCanonicalUUID(enrolmentId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMLocalAdminReceipt>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/local-admin/rotations`, {
        method: 'POST', body: {}, expectedStatus: 202, idempotencyKey: rotationIdempotencyKey,
      }, (value) => parseMDMLocalAdminReceipt(value, enrolmentId))
    },
    revealMDMLocalAdminPassword(enrolmentId, credentialId, reasonCode) {
      if (!isCanonicalUUID(enrolmentId) || !isCanonicalUUID(credentialId)) return Promise.reject(ConsoleAPIError.invalidResponse())
      return request<MDMLocalAdminReveal>(`/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/local-admin/reveal`, {
        method: 'POST', body: { credentialId, reasonCode }, suppressIdempotencyKey: true,
      }, (value) => parseMDMLocalAdminReveal(value, enrolmentId, credentialId))
    },
    getMDMLinkSuggestions(query) {
      const suffix = query === undefined ? '' : '?' + new URLSearchParams(query).toString()
      return request('/api/v1/mdm/device-correlations/suggestions' + suffix, {}, (value) => {
        const page = parseMDMLinkSuggestions(value)
        if (query && 'cursor' in query && page.nextCursor === query.cursor) throw ConsoleAPIError.invalidResponse()
        if (query && !('cursor' in query)) {
          const belongs = (item: MDMLinkSuggestion) => 'deviceId' in query
            ? item.agents.some(agent => agent.deviceId === query.deviceId)
            : item.enrolmentId === query.enrolmentId
          if (page.nextCursor !== undefined || !page.items.every(belongs)) throw ConsoleAPIError.invalidResponse()
        }
        return page
      })
    },
    reviewMDMLink(link, agentDeviceId) {
      if (agentDeviceId !== null && !link.agents.some(agent => agent.deviceId === agentDeviceId)) {
        return Promise.reject(ConsoleAPIError.invalidResponse())
      }
      const expectedAgentDeviceId = link.status === 'high' ? link.agents[0]!.deviceId : null
      return request(`/api/v1/mdm/device-correlations/${encodeURIComponent(link.deviceChannelId)}/resolutions`, {
        method: 'POST', body: { agentDeviceId, expectedAgentDeviceId },
      }, value => {
        if (!isMDMCorrelation(value) || value.status !== (agentDeviceId === null ? 'uncorrelated' : 'verified')) {
          throw ConsoleAPIError.invalidResponse()
        }
        return value
      })
    },
		getUncorrelatedMDMEnrolments() {
			return request<readonly MDMUncorrelatedEnrolment[]>('/api/v1/mdm/uncorrelated-enrolments', {}, parseMDMUncorrelatedEnrolments)
		},
    async retireDevices(deviceIds, retirementIdempotencyKey) {
      const canonicalDeviceIds = canonicalRetirementDeviceIDs(deviceIds)
      return await request<DeviceRetirementResult>('/api/v1/device-retirements', {
        method: 'POST',
        body: { deviceIds: canonicalDeviceIds },
        idempotencyKey: retirementIdempotencyKey,
      }, (value) => parseDeviceRetirementResult(value, canonicalDeviceIds))
    },
    getHomebrewInventory(deviceId, query) {
      return request<HomebrewInventory>(
        consoleListPath(`/api/v1/devices/${encodeURIComponent(deviceId)}/inventory/homebrew`, query),
        {}, (value) => bindHomebrewInventory(value, deviceId),
      )
    },
    getHomebrewCompliance(deviceId) {
      return request<HomebrewCompliance>(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/compliance/homebrew`,
        {}, (value) => bindHomebrewCompliance(value, deviceId),
      )
    },
    reviewHomebrewBreach(deviceId) {
      return request<HomebrewBreachReview>(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/compliance/homebrew/breach`,
        {}, parseHomebrewBreachReview,
      )
    },
    clearHomebrewBreach(deviceId, executionId, reason) {
      return request<void>(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/compliance/homebrew/breach/clear`,
        { method: 'POST', body: { executionId, reason }, suppressIdempotencyKey: true },
        (value) => parseHomebrewBreachClearance(value, executionId),
      )
    },
    getFleetDiagnosticsLevels() {
      return request<DiagnosticsConfiguration>('/api/v1/diagnostics-levels', {}, (value) => parseDiagnosticsConfiguration(value, true))
    },
    listDiagnosticsOverrides(groupAfter, deviceAfter) {
      const params = new URLSearchParams()
      if (groupAfter) params.set('groupAfter', groupAfter)
      if (deviceAfter) params.set('deviceAfter', deviceAfter)
      const suffix = params.size === 0 ? '' : `?${params}`
      return request<DiagnosticsOverridePage>(`/api/v1/diagnostics-levels/overrides${suffix}`, {}, parseDiagnosticsOverridePage)
    },
    getGroupDiagnosticsLevels(groupId) {
      return request<DiagnosticsConfiguration>(`/api/v1/device-groups/${encodeURIComponent(groupId)}/diagnostics-levels`, {}, (value) => parseDiagnosticsConfiguration(value, true))
    },
    getDeviceDiagnosticsLevels(deviceId) {
      return request<DiagnosticsConfiguration>(`/api/v1/devices/${encodeURIComponent(deviceId)}/diagnostics-levels`, {}, (value) => parseDiagnosticsConfiguration(value, true))
    },
    async setFleetDiagnosticsLevels(diagnostics) {
      await request<void>('/api/v1/diagnostics-levels', { method: 'PUT', body: diagnostics, expectedStatus: 204, emptyResponse: true })
    },
    async setGroupDiagnosticsLevels(groupId, diagnostics) {
      await request<void>(`/api/v1/device-groups/${encodeURIComponent(groupId)}/diagnostics-levels`, { method: 'PUT', body: diagnostics, expectedStatus: 204, emptyResponse: true })
    },
    async setDeviceDiagnosticsLevels(deviceId, diagnostics) {
      await request<void>(`/api/v1/devices/${encodeURIComponent(deviceId)}/diagnostics-levels`, { method: 'PUT', body: diagnostics, expectedStatus: 204, emptyResponse: true })
    },
    async clearFleetDiagnosticsLevels() {
      await request<void>('/api/v1/diagnostics-levels', { method: 'DELETE', expectedStatus: 204, emptyResponse: true })
    },
    async clearGroupDiagnosticsLevels(groupId) {
      await request<void>(`/api/v1/device-groups/${encodeURIComponent(groupId)}/diagnostics-levels`, { method: 'DELETE', expectedStatus: 204, emptyResponse: true })
    },
    async clearDeviceDiagnosticsLevels(deviceId) {
      await request<void>(`/api/v1/devices/${encodeURIComponent(deviceId)}/diagnostics-levels`, { method: 'DELETE', expectedStatus: 204, emptyResponse: true })
    },
    getHomebrewInventoryHistory(deviceId, query) {
      return request<HomebrewInventoryHistory>(
        consoleListPath(`/api/v1/devices/${encodeURIComponent(deviceId)}/inventory/homebrew/history`, query),
        {}, (value) => bindDevicePage(parseHomebrewInventoryHistory(value), deviceId),
      )
    },
    getHomebrewInventoryHistoryDiff(deviceId, fromObservationId, toObservationId, query) {
      const parameters = new URLSearchParams({ fromObservationId, toObservationId })
      appendConsoleListQuery(parameters, query)
      return request<HomebrewInventoryHistoryDiff>(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/inventory/homebrew/history/diff?${parameters.toString()}`,
        {}, (value) => bindHomebrewInventoryHistoryDiff(value, deviceId, fromObservationId, toObservationId),
      )
    },
    getPackageCurrentDevices(kind, identity, query) {
      return request<PackageCurrentDevicePage>(packageQuery('/api/v1/inventory/homebrew/packages', kind, identity, query), {}, (value) => bindPackageCurrentDevicePage(value, kind, identity))
    },
    getPackageHistory(kind, identity, query) {
      return request<PackageHistoryEventPage>(packageQuery('/api/v1/inventory/homebrew/packages/history', kind, identity, query), {}, (value) => bindPackageHistoryEventPage(value, kind, identity))
    },
    getFleetPackages(kind, search, outdatedOnly, license, hideDependencies, includeVersionSummaries) {
      const parameters = fleetPackageParameters(kind, search, outdatedOnly, license, hideDependencies, includeVersionSummaries)
      return request<FleetPackagePage>(`/api/v1/inventory/homebrew/package-rollups?${parameters.toString()}`, {}, parseFleetPackagePage)
    },
    getFleetPackage(kind, identity, outdatedOnly) {
      const parameters = new URLSearchParams({ kind, identity })
	  if (outdatedOnly === true) parameters.set('outdated', 'true')
      return request<FleetPackageDetail>(`/api/v1/inventory/homebrew/package-rollups/detail?${parameters.toString()}`, {}, (value) => parseFleetPackageDetail(value, kind, identity))
    },
	listObservedTaps() { return request<ObservedTapPage>('/api/v1/taps', {}, parseObservedTapPage) },
	getLicenseRollups() { return request<LicenseRollupPage>('/api/v1/inventory/homebrew/licence-rollups', {}, parseLicenseRollupPage) },
	getInvalidDeclarations(offset, signal) {
    return request<InvalidDeclarationPage>(`/api/v1/dashboard?invalidDeclarations=${offset}`, { signal }, value => parseInvalidDeclarations(value, offset))
  },
  getFleetDashboard(options) {
	  return request<FleetDashboard>('/api/v1/dashboard', { method: 'GET', background: options?.background === true }, parseFleetDashboard)
	},
    getHomebrewComplianceHistory(deviceId, query) {
      return request<HomebrewComplianceHistory>(
        consoleListPath(`/api/v1/devices/${encodeURIComponent(deviceId)}/compliance/homebrew/history`, query),
        {}, (value) => bindDevicePage(parseHomebrewComplianceHistory(value), deviceId),
      )
    },
    getDeviceTimeline(deviceId, query) {
      return request<DeviceTimeline>(consoleListPath(`/api/v1/devices/${encodeURIComponent(deviceId)}/timeline`, query), {}, (value) => bindDevicePage(parseDeviceTimeline(value), deviceId))
    },
    getPackageAdoption(deviceId) {
      return request<PackageAdoptionPage>(`/api/v1/devices/${encodeURIComponent(deviceId)}/packages/adoption`, {}, (value) => bindPackageAdoptionPage(value, deviceId))
    },
    getPolicy() {
      return request<PolicyView>('/api/v1/policy', {}, parsePolicyView)
    },
    activatePolicy(policy) {
      return request<PolicyActivationResult>('/api/v1/policy/activate', {
        method: 'POST',
        body: policy,
      })
    },
    getOIDCConnection() {
      return request<OIDCConnectionView>('/api/v1/oidc/connection', {}, parseOIDCConnectionView)
    },
    getAdmissionQuota() {
      return request<AdmissionQuotaView>('/api/v1/admission/quotas', {}, parseAdmissionQuotaView)
    },
    getRetentionPolicy() {
      return request<RetentionPolicyView>('/api/v1/retention/policy', {}, parseRetentionPolicyView)
    },
    getRetentionPreview() {
      return request<RetentionPreview>('/api/v1/retention/preview', {}, parseRetentionPreview)
    },
    getMaintenanceHealth(options) {
      return request<MaintenanceHealthView>('/api/v1/maintenance/health', { method: 'GET', background: options?.background === true }, parseMaintenanceHealthView)
    },
    updateRetentionPolicy(policy) {
      return request<RetentionPolicyUpdateResult>('/api/v1/retention/policy', {
        method: 'POST',
        body: policy,
      }, parseRetentionPolicyUpdateResult)
    },
  }
}

const httpUnauthorized = 401

export function fleetPackageParameters(kind: PackageKind, search?: string, outdatedOnly?: boolean, license?: string | null, hideDependencies?: boolean, includeVersionSummaries?: boolean): URLSearchParams {
  const parameters = new URLSearchParams({ kind })
  if (search !== undefined && search !== '') parameters.set('search', search)
  if (outdatedOnly === true) parameters.set('outdated', 'true')
  if (license === null) parameters.set('licenseUnknown', 'true')
  else if (license !== undefined && license !== '') parameters.set('license', license)
  if (hideDependencies === true) parameters.set('hideDependencies', 'true')
  if (includeVersionSummaries === true) parameters.set('includeVersionSummaries', 'true')
  return parameters
}

export function consoleListPath(path: string, query: ConsoleListInput | undefined): string {
  const parameters = new URLSearchParams()
  appendConsoleListQuery(parameters, query)
  const encoded = parameters.toString()
  return encoded === '' ? path : `${path}?${encoded}`
}

function appendConsoleListQuery(parameters: URLSearchParams, query: ConsoleListInput | undefined): void {
  if (query === undefined) return
  if (typeof query === 'string') {
    if (query !== '') parameters.set('cursor', query)
    return
  }
  if (query.search !== undefined && query.search !== '') parameters.set('search', query.search)
  if (query.sort !== undefined) parameters.set('sort', query.sort)
  if (query.direction !== undefined) parameters.set('direction', query.direction)
  if (query.cursor !== undefined && query.cursor !== '') parameters.set('cursor', query.cursor)
  for (const [key, value] of Object.entries(query.filters ?? {})) {
    if (value !== '') parameters.set(key, value)
  }
}

function packageQuery(path: string, kind: PackageKind, identity: string, controls: ConsoleListInput | undefined): string {
  const parameters = new URLSearchParams({ kind, identity })
  appendConsoleListQuery(parameters, controls)
  return `${path}?${parameters.toString()}`
}

function parseDeviceFacts(value: unknown, expectedDeviceId: string): DeviceFacts {
  const record = exactResponseRecord(value, ['deviceId', 'observationId', 'collectedAt', 'acceptedAt', 'facts'])
  if (record.deviceId !== expectedDeviceId || !isCanonicalUUID(record.observationId) || !isTimestamp(record.collectedAt) || !isTimestamp(record.acceptedAt)) throw ConsoleAPIError.invalidResponse()
  const rawFacts = record.facts
  const revision = rawFacts !== null && typeof rawFacts === 'object' && !Array.isArray(rawFacts) ? (rawFacts as Record<string, unknown>).hashRevision : undefined
  const isV5 = revision === 'brewmdm.device-facts/v5'
  if (isV5 || (revision === 'brewmdm.device-facts/v3' && (rawFacts as Record<string, unknown>).platform === 'linux')) {
    validateLinuxDeviceFacts(rawFacts, isV5, record.collectedAt)
    return record as unknown as DeviceFacts
  }
  const isV4 = revision === 'brewmdm.device-facts/v4'
  const hasPlatform = revision === 'brewmdm.device-facts/v3' || isV4
  if (!hasPlatform && revision !== 'brewmdm.device-facts/v1' && revision !== 'brewmdm.device-facts/v2') throw ConsoleAPIError.invalidResponse()
  const required = ['hashRevision', 'collectedAt', 'operatingSystem', 'hardware', 'runtime', 'security']
  if (hasPlatform) required.push('platform')
  if (isV4) required.push('commandLineTools')
  const optional = ['configurationProfiles']
  if (revision !== 'brewmdm.device-facts/v1') optional.push('homebrewPrefixObservations')
  const facts = responseRecord(rawFacts, required, optional)
  if (hasPlatform && facts.platform !== 'macos') throw ConsoleAPIError.invalidResponse()
  if (isV4) validateDeviceCommandLineTools(facts.commandLineTools)
  const operatingSystem = exactResponseRecord(facts.operatingSystem, ['name', 'version', 'build'])
  const hardware = exactResponseRecord(facts.hardware, ['modelIdentifier', 'marketingName', 'architecture', 'chip', 'physicalMemoryBytes', 'storageCapacityBytes', 'storageFreeBytes', 'serialNumber'])
  const runtime = exactResponseRecord(facts.runtime, ['uptimeSeconds', 'lastBootAt', 'locale', 'timeZone'])
  const security = responseRecord(facts.security, ['systemIntegrityProtectionEnabled', 'fileVaultEnabled', 'gatekeeperEnabled', 'firewallEnabled', 'secureBoot', 'xprotectVersion'], ['daemonPrivacyGrants'])
  if (facts.hashRevision !== revision || !isTimestamp(facts.collectedAt) || operatingSystem.name !== 'macOS' || typeof operatingSystem.version !== 'string' || operatingSystem.version === '' || typeof operatingSystem.build !== 'string' || operatingSystem.build === '' ||
      !isNullableString(hardware.modelIdentifier) || !isNullableString(hardware.marketingName) || (hardware.architecture !== 'arm64' && hardware.architecture !== 'x86_64') || !isNullableString(hardware.chip) || !isNullableCount(hardware.physicalMemoryBytes) || !isNullableCount(hardware.storageCapacityBytes) || !isNullableCount(hardware.storageFreeBytes) || !isNullableString(hardware.serialNumber) ||
      !isNullableCount(runtime.uptimeSeconds) || !isNullableTimestamp(runtime.lastBootAt) || !isNullableString(runtime.locale) || !isNullableString(runtime.timeZone) ||
      !isNullableBoolean(security.systemIntegrityProtectionEnabled) || !isNullableBoolean(security.fileVaultEnabled) || !isNullableBoolean(security.gatekeeperEnabled) || !isNullableBoolean(security.firewallEnabled) || (security.secureBoot !== null && security.secureBoot !== 'full' && security.secureBoot !== 'medium' && security.secureBoot !== 'none') || !isNullableString(security.xprotectVersion) ||
      !validDeviceDaemonPrivacyGrants(security.daemonPrivacyGrants) || !validDeviceConfigurationProfiles(facts.configurationProfiles) ||
      !validDeviceHomebrewPrefixObservations(facts.homebrewPrefixObservations)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as DeviceFacts
}

const linuxSecurityStates = {
  uefiSecureBoot: ['enabled', 'disabled', 'not-uefi', 'unknown'],
  kernelLockdown: ['none', 'integrity', 'confidentiality', 'unknown'],
  selinux: ['enforcing', 'permissive', 'not-active', 'unknown'],
  appArmor: ['enabled', 'not-active', 'unknown'],
  rootVolumeEncryption: ['dm-crypt', 'none', 'unknown'],
} as const

function validateLinuxDeviceFacts(value: unknown, isV5: boolean, collectedAt: string): void {
  const facts = exactResponseRecord(value, ['hashRevision', 'platform', 'collectedAt', 'operatingSystem', 'hardware', 'runtime', 'security', ...(isV5 ? ['ubuntuSecurityUpdates'] : [])])
  const operatingSystem = exactResponseRecord(facts.operatingSystem, ['name', 'distributionId', 'version', 'kernelRelease'])
  const hardware = exactResponseRecord(facts.hardware, ['modelIdentifier', 'marketingName', 'architecture', 'chip', 'physicalMemoryBytes', 'storageCapacityBytes', 'storageFreeBytes', 'serialNumber'])
  const runtime = exactResponseRecord(facts.runtime, ['uptimeSeconds', 'lastBootAt', 'locale', 'timeZone'])
  const security = exactResponseRecord(facts.security, Object.keys(linuxSecurityStates))
  if (facts.platform !== 'linux' || !isTimestamp(facts.collectedAt) || operatingSystem.name !== 'Linux' || !isNullableString(operatingSystem.distributionId) || !isNullableString(operatingSystem.version) || typeof operatingSystem.kernelRelease !== 'string' || operatingSystem.kernelRelease === '' ||
      !isNullableString(hardware.modelIdentifier) || hardware.marketingName !== null || (hardware.architecture !== 'arm64' && hardware.architecture !== 'x86_64') || !isNullableString(hardware.chip) || !isNullableCount(hardware.physicalMemoryBytes) || !isNullableCount(hardware.storageCapacityBytes) || !isNullableCount(hardware.storageFreeBytes) || hardware.serialNumber !== null ||
      !isNullableCount(runtime.uptimeSeconds) || !isNullableTimestamp(runtime.lastBootAt) || !isNullableString(runtime.locale) || !isNullableString(runtime.timeZone) ||
      Object.entries(linuxSecurityStates).some(([name, states]) => !(states as readonly unknown[]).includes(security[name]))) throw ConsoleAPIError.invalidResponse()
  if (isV5) {
    if (operatingSystem.distributionId !== 'ubuntu' || operatingSystem.version !== '24.04' ||
        facts.collectedAt !== collectedAt || !isUbuntuTimestamp(facts.collectedAt)) throw ConsoleAPIError.invalidResponse()
    validateUbuntuSecurityUpdates(facts.ubuntuSecurityUpdates, collectedAt)
  }
}

function isUbuntuTimestamp(value: unknown): value is string {
  return isUTCTimestamp(value) && !value.startsWith('0000') && !value.includes('.')
}

function isUbuntuPackageVersion(value: unknown): value is string {
  return typeof value === 'string' && value.length <= ubuntuLimits.packageVersionUtf8Bytes && /^[A-Za-z0-9.+:~-]+$/u.test(value)
}

function validateUbuntuSecurityUpdates(value: unknown, collectedAt: string): void {
  if (value !== null && typeof value === 'object' && 'state' in value && (value.state === 'unavailable' || value.state === 'stale')) {
    exactResponseRecord(value, ['state'])
    return
  }
  const report = exactResponseRecord(value, ['state', 'observedAt', 'indexExpiresAt', 'updates'])
  if (report.state !== 'complete' || !isUbuntuTimestamp(report.observedAt) || !isUbuntuTimestamp(report.indexExpiresAt) ||
      !Array.isArray(report.updates) || report.updates.length > ubuntuLimits.maximumUpdates) throw ConsoleAPIError.invalidResponse()
  const observed = Date.parse(report.observedAt)
  const collected = Date.parse(collectedAt)
  const expires = Date.parse(report.indexExpiresAt)
  if (observed > collected || collected - observed > ubuntuLimits.maximumAssessmentAgeSeconds * 1000 ||
      collected >= expires || expires - observed > ubuntuLimits.maximumIndexLifetimeSeconds * 1000) throw ConsoleAPIError.invalidResponse()
  const identities = new Set<string>()
  for (const update of report.updates) {
    const row = exactResponseRecord(update, ['name', 'architecture', 'installed', 'candidate', 'eligibility'])
    // These fields accept only ASCII, so string lengths are also UTF-8 byte lengths.
    if (typeof row.name !== 'string' || row.name.length > ubuntuLimits.packageNameUtf8Bytes || !/^[a-z0-9][a-z0-9+.-]+$/u.test(row.name) ||
        typeof row.architecture !== 'string' || row.architecture.length > ubuntuLimits.packageArchitectureUtf8Bytes || !/^[a-z0-9-]+$/u.test(row.architecture) ||
        !isUbuntuPackageVersion(row.installed) || !isUbuntuPackageVersion(row.candidate) || row.installed === row.candidate ||
        (row.eligibility !== 'eligible' && row.eligibility !== 'held' && row.eligibility !== 'blocked')) throw ConsoleAPIError.invalidResponse()
    const identity = row.name + ':' + row.architecture
    if (identities.has(identity)) throw ConsoleAPIError.invalidResponse()
    identities.add(identity)
  }
}

const commandLineToolsPath = '/Library/Developer/CommandLineTools'

function validateDeviceCommandLineTools(value: unknown): void {
  const tools = exactResponseRecord(value, ['state', 'version', 'path'])
  if (tools.state === 'installed') {
    if (tools.path === commandLineToolsPath && (tools.version === null ||
        (typeof tools.version === 'string' && /^[0-9]+(?:\.[0-9]+)*(?![\s\S])/u.test(tools.version)))) return
  } else if ((tools.state === 'not-installed' || tools.state === 'incomplete' || tools.state === 'undetermined') &&
      tools.version === null && tools.path === null) return
  throw ConsoleAPIError.invalidResponse()
}

function validDeviceHomebrewPrefixObservations(value: unknown): boolean {
  if (value === undefined) return true
  try {
    const pair = exactResponseRecord(value, ['optHomebrew', 'usrLocal'])
    return [pair.optHomebrew, pair.usrLocal].every((state) => state === 'present' || state === 'absent' || state === 'undetermined')
  } catch {
    return false
  }
}

// Both members are null, or the family is one of the platform's own.
export function validMDMPlatformPair(platform: unknown, modelFamily: unknown): boolean {
  if (platform === null || modelFamily === null)
    return platform === null && modelFamily === null
  return (
    typeof platform === 'string' &&
    Object.hasOwn(mdmPlatformFamilies, platform) &&
    (mdmPlatformFamilies[platform as MDMPlatform] as readonly unknown[]).includes(modelFamily)
  )
}

function parseMDMFleetEnrolment(value: unknown): MDMFleetEnrolment {
  const item = responseRecord(value, [
    'enrolmentId',
    'platform',
    'modelFamily',
    'osVersion',
    'state',
    'correlation',
    'lastSeenAt',
    'createdAt',
    'apns',
    'enrolmentType',
    'supervised',
    'ade',
    'bootstrapEscrow',
    'serialNumber',
  ], ['inventorySearch', 'inactivity', 'deviceName', 'logicalName', 'modelName', 'assignedUser', 'assetTag', 'department', 'location'])
  if (
    !isCanonicalUUID(item.enrolmentId) ||
    !validMDMPlatformPair(item.platform, item.modelFamily) ||
    !isNullableString(item.osVersion) ||
    !['active', 'disabled', 'checked-out', 'retired'].includes(
      item.state as string,
    ) ||
    ![
      'pending',
      'uncorrelated',
      'conflict',
      'high',
      'verified',
      'not-applicable',
    ].includes(
      item.correlation as string,
    ) ||
    !isTimestamp(item.lastSeenAt) ||
    !isTimestamp(item.createdAt) ||
    ![
      'device',
      'user',
      'shared-ipad',
      'user-enrollment-device',
      'user-enrollment',
    ].includes(item.enrolmentType as string) ||
    (item.supervised !== null && typeof item.supervised !== 'boolean') ||
    typeof item.ade !== 'boolean' ||
    !['present', 'absent', 'not-applicable'].includes(
      item.bootstrapEscrow as string,
    ) ||
    !isNullableString(item.serialNumber) ||
    [item.assignedUser, item.assetTag, item.department, item.location].some((field) => field !== undefined && typeof field !== 'string') ||
    [item.deviceName, item.logicalName, item.modelName].some((field) => field !== undefined && !isNullableString(field)) ||
    (item.inventorySearch !== undefined && (!Array.isArray(item.inventorySearch) || !item.inventorySearch.every((term) => typeof term === 'string' && term.length > 0))) ||
    (item.inactivity !== undefined && (item.state !== 'active' || !isMDMInactivity(item.inactivity)))
  )
    throw ConsoleAPIError.invalidResponse()
  const apns = exactResponseRecord(item.apns, ['lastOutcome', 'lastOutcomeAt', 'contactAfterAcceptance'])
  const { lastOutcome, lastOutcomeAt, contactAfterAcceptance } = apns
  switch (lastOutcome) {
    case null:
      if (lastOutcomeAt !== null || contactAfterAcceptance !== null)
        throw ConsoleAPIError.invalidResponse()
      break
    case 'accepted':
      if (!isUTCTimestamp(lastOutcomeAt) || typeof contactAfterAcceptance !== 'boolean')
        throw ConsoleAPIError.invalidResponse()
      break
    case 'rejected':
    case 'certificate_alarm':
      if (!isUTCTimestamp(lastOutcomeAt) || contactAfterAcceptance !== null)
        throw ConsoleAPIError.invalidResponse()
      break
    default:
      throw ConsoleAPIError.invalidResponse()
  }
  return item as unknown as MDMFleetEnrolment
}
// Every listed enrolment must report the state that was asked for, so a server
// that ignored the filter is an invalid response, not a mislabelled list.
function parseMDMFleetEnrolments(value: unknown, state: MDMFleetEnrolmentListState): MDMFleetEnrolmentPage {
  const page = exactResponseRecord(value, ['enrolments', 'nextCursor'])
  if (
    !Array.isArray(page.enrolments) ||
    (page.nextCursor !== null && !isCanonicalUUID(page.nextCursor))
  )
    throw ConsoleAPIError.invalidResponse()
  const enrolments = page.enrolments.map(parseMDMFleetEnrolment)
  if (
    enrolments.some(
      (item, index) =>
        (state !== 'all' && item.state !== state) ||
        item.correlation === 'verified' ||
        (index > 0 && item.enrolmentId <= enrolments[index - 1]!.enrolmentId),
    ) ||
    (page.nextCursor !== null &&
      page.nextCursor !== enrolments.at(-1)?.enrolmentId)
  )
    throw ConsoleAPIError.invalidResponse()
  return { enrolments, nextCursor: page.nextCursor as string | null }
}

function parseMDMDeclarationDrift(value: unknown, cursor = ''): MDMDeclarationDriftPage {
  const page = exactResponseRecord(value, ['readAt', 'items', 'nextCursor'])
  if (!isTimestamp(page.readAt) || !Array.isArray(page.items))
    throw ConsoleAPIError.invalidResponse()
  let previous = cursor
  for (const value of page.items) {
    const item = exactResponseRecord(value, [
      'enrolmentId', 'channel', 'verdict', 'assignedCount', 'lastReportAt',
    ])
    if (
      !isCanonicalUUID(item.enrolmentId) ||
      item.enrolmentId <= previous ||
      (item.channel !== 'device' && item.channel !== 'user') ||
      (item.verdict !== 'in-sync' &&
        item.verdict !== 'drifting' &&
        item.verdict !== 'unreported' &&
        item.verdict !== 'not-targeted') ||
      typeof item.assignedCount !== 'number' ||
      !Number.isSafeInteger(item.assignedCount) ||
      item.assignedCount < 0 ||
      !isNullableTimestamp(item.lastReportAt)
    )
      throw ConsoleAPIError.invalidResponse()
    previous = item.enrolmentId
  }
  if (page.nextCursor !== null && (previous === cursor || page.nextCursor !== previous))
    throw ConsoleAPIError.invalidResponse()
  return page as unknown as MDMDeclarationDriftPage
}

function parseMDMEnrolmentReturnApproval(value: unknown, requestId: string): void {
  const result = exactResponseRecord(value, ['schemaVersion', 'requestId'])
  if (result.schemaVersion !== 1 || result.requestId !== requestId) throw ConsoleAPIError.invalidResponse()
}
function parseMDMEnrolmentRebindRefusals(value: unknown, cursor = ''): MDMEnrolmentRebindRefusalPage {
  const page = exactResponseRecord(value, ['refusals', 'nextCursor'])
  if (!Array.isArray(page.refusals) || (page.nextCursor !== null && (typeof page.nextCursor !== 'string' || !/^[0-9a-f]{64}$/.test(page.nextCursor) || page.nextCursor <= cursor))) throw ConsoleAPIError.invalidResponse()
  const subjects = new Set<string>()
  for (const value of page.refusals) {
    const approval = typeof value === 'object' && value !== null && 'reason' in value && value.reason === 'approval-required'
    const row = exactResponseRecord(value, ['subjectKind', 'subjectId', 'enrolmentId', 'reason', 'lastRefusedAt', 'channelHold', ...(approval ? ['requestId', 'expiresAt', 'approvalState'] : [])])
    if (approval && (row.subjectKind !== 'enrolment' || !isCanonicalUUID(row.requestId) || !isTimestamp(row.expiresAt) || (row.approvalState !== 'pending' && row.approvalState !== 'approved'))) throw ConsoleAPIError.invalidResponse()
    const key = approval ? row.requestId : row.subjectId
    if ((row.subjectKind !== 'enrolment' && row.subjectKind !== 'device-channel') || !isCanonicalUUID(row.subjectId) || (row.enrolmentId !== null && !isCanonicalUUID(row.enrolmentId)) || (row.subjectKind === 'enrolment' && row.enrolmentId !== row.subjectId) || (!approval && row.reason !== 'foreign-lineage-held-channel') || !isTimestamp(row.lastRefusedAt) || !isCanonicalUUID(key) || subjects.has(key)) throw ConsoleAPIError.invalidResponse()
    subjects.add(key)
    parseMDMFleetChannelHold(row.channelHold, row.channelHold === null ? 'retired' : 'disabled')
    const hold = row.channelHold as MDMFleetChannelHold | null
    if (row.enrolmentId === null && (hold === null || hold.state === 'held')) throw ConsoleAPIError.invalidResponse()
  }
  return page as unknown as MDMEnrolmentRebindRefusalPage
}
function parseMDMFleetEnrolmentDetail(value: unknown, expected: string, choiceRead: boolean): MDMFleetEnrolmentDetail {
  const detail = responseRecord(value, [
    'enrolment',
    'inventory',
    'declarativeStatus',
    'deviceFacts',
    'actions',
    'lostMode',
    'settingsCommands',
    'channelHold',
    'personallyOwned',
    'installedApplications',
    'certificates',
  ], ['checkInWarning', 'managementApp', 'fileVaultReveal', 'agentPackages', 'agentPackagesTruncated', 'enrolledBy', 'managedMigration', 'activationLockAtEnrolment', 'timeZoneAtEnrolment', 'inventoryAnswers', 'identity', 'intendedDeviceName', 'removeManagement', 'enrolmentHistory', 'enrolmentHistoryTruncated', 'statusFacts', 'declarativeChannel', 'sharedIpadRoster'])
  if ('checkInWarning' in detail && detail.checkInWarning !== 'certificate' && detail.checkInWarning !== 'request') throw ConsoleAPIError.invalidResponse()
  if ('enrolmentHistory' in detail) {
    if (!Array.isArray(detail.enrolmentHistory) || detail.enrolmentHistory.length === 0) throw ConsoleAPIError.invalidResponse()
    for (const value of detail.enrolmentHistory) {
      const event = exactResponseRecord(value, ['kind', 'at'])
      if (!mdmEnrolmentHistoryKinds.some(kind => kind === event.kind) || !isTimestamp(event.at)) throw ConsoleAPIError.invalidResponse()
    }
  }
  if ('enrolmentHistoryTruncated' in detail && (detail.enrolmentHistoryTruncated !== true || !('enrolmentHistory' in detail))) throw ConsoleAPIError.invalidResponse()
  if ('managementApp' in detail) {
    const app = exactResponseRecord(detail.managementApp, ['appVersion', 'lastSeenAt'])
    if ((app.appVersion !== null && typeof app.appVersion !== 'string') || !isTimestamp(app.lastSeenAt)) throw ConsoleAPIError.invalidResponse()
  }
  if ('identity' in detail) {
    const identity = responseRecord(detail.identity, ['expiresAt', 'state'], ['acmeReplacementRevision', 'issuer'])
    if (!isTimestamp(identity.expiresAt) || !['current', 'due', 'pending', 'failed', 'expired', 'unavailable'].includes(identity.state as string) ||
        ('acmeReplacementRevision' in identity && !isACMEReplacementRevision(identity.acmeReplacementRevision))) throw ConsoleAPIError.invalidResponse()
    if ('issuer' in identity) {
      const issuer = responseRecord(identity.issuer, ['kind'], ['id', 'name'])
      const named = 'id' in issuer || 'name' in issuer
      if (!(issuer.kind === 'built-in' && !named) &&
          !(issuer.kind === 'external' && isCanonicalUUID(issuer.id) && typeof issuer.name === 'string' && issuer.name !== '')) throw ConsoleAPIError.invalidResponse()
    }
  }
  if ('inventoryAnswers' in detail) {
    const answers = responseRecord(detail.inventoryAnswers, [], mdmInventoryQueryTypes)
    if (Object.values(answers).some((answer) => answer !== null && !isTimestamp(answer))) throw ConsoleAPIError.invalidResponse()
  }
  if ('sharedIpadRoster' in detail) {
    const roster = exactResponseRecord(detail.sharedIpadRoster, ['observedAt', 'users'])
    if (roster.observedAt === null ? roster.users !== null : !isUTCTimestamp(roster.observedAt) || !Array.isArray(roster.users))
      throw ConsoleAPIError.invalidResponse()
    const userListAnswer = (detail.inventoryAnswers as MDMFleetEnrolmentDetail['inventoryAnswers'])?.UserList
    if (userListAnswer !== undefined && userListAnswer !== roster.observedAt)
      throw ConsoleAPIError.invalidResponse()
    if (Array.isArray(roster.users)) {
      for (const value of roster.users) {
        const user = responseRecord(value, ['userName'], ['isLoggedIn', 'hasDataToSync', 'dataQuotaBytes', 'dataUsedBytes'])
        if (
          typeof user.userName !== 'string' || user.userName === '' ||
          ('isLoggedIn' in user && typeof user.isLoggedIn !== 'boolean') ||
          ('hasDataToSync' in user && typeof user.hasDataToSync !== 'boolean') ||
          ('dataQuotaBytes' in user && !isUint64DecimalString(user.dataQuotaBytes)) ||
          ('dataUsedBytes' in user && !isUint64DecimalString(user.dataUsedBytes))
        ) throw ConsoleAPIError.invalidResponse()
      }
    }
  }
  if ((detail.agentPackages !== undefined && (!Array.isArray(detail.agentPackages) || !detail.agentPackages.every(isAgentPackageStatus))) ||
      (detail.agentPackagesTruncated !== undefined && detail.agentPackagesTruncated !== true)) throw ConsoleAPIError.invalidResponse()
  if ('enrolledBy' in detail) {
    const custodian = exactResponseRecord(detail.enrolledBy, ['provider', 'subjectId', 'userName', 'signedInAt'])
    if (typeof custodian.provider !== 'string' || typeof custodian.subjectId !== 'string' || (custodian.userName !== null && typeof custodian.userName !== 'string') || !isTimestamp(custodian.signedInAt)) throw ConsoleAPIError.invalidResponse()
  }
  if ('managedMigration' in detail) {
    const migration = exactResponseRecord(detail.managedMigration, ['movedAt', 'releaseOutcome', 'releasedAt'])
    if (!isTimestamp(migration.movedAt) || (migration.releaseOutcome === null ? migration.releasedAt !== null : (migration.releaseOutcome !== 'ready' && migration.releaseOutcome !== 'incomplete') || !isTimestamp(migration.releasedAt))) throw ConsoleAPIError.invalidResponse()
  }
  const enrolment = parseMDMFleetEnrolment(detail.enrolment)
  if ('activationLockAtEnrolment' in detail && (!mdmActivationLockAtEnrolmentOutcomes.some(outcome => outcome === detail.activationLockAtEnrolment) || enrolment.platform !== 'ios'))
    throw ConsoleAPIError.invalidResponse()
  if ('timeZoneAtEnrolment' in detail) {
    const sent = exactResponseRecord(detail.timeZoneAtEnrolment, ['timeZone', 'state', 'reason'])
    if (enrolment.platform !== 'ios' || typeof sent.timeZone !== 'string' || sent.timeZone === '' ||
        !mdmTimeZoneAtEnrolmentStates.some(state => state === sent.state) ||
        (sent.state === 'refused' ? typeof sent.reason !== 'string' || sent.reason === '' : sent.reason !== null))
      throw ConsoleAPIError.invalidResponse()
  }
  if ('sharedIpadRoster' in detail && enrolment.platform !== 'ios')
    throw ConsoleAPIError.invalidResponse()
  if ('declarativeChannel' in detail) {
    const channel = detail.declarativeChannel
    if (!isMDMDeclarativeChannel(channel) || enrolment.state !== 'active' || channel.enrolmentId !== expected || channel.channel !== 'device')
      throw ConsoleAPIError.invalidResponse()
  }
  if ('statusFacts' in detail && (enrolment.platform !== 'ios' || enrolment.state !== 'active' || detail.personallyOwned !== false ||
      !Array.isArray(detail.statusFacts) || !detail.statusFacts.every(isMDMDeclarativeFact))) throw ConsoleAPIError.invalidResponse()
  if ('intendedDeviceName' in detail && (!enrolment.ade || enrolment.state !== 'active' || detail.personallyOwned !== false || (enrolment.platform !== 'macos' && enrolment.platform !== 'ios' && enrolment.platform !== 'tvos' && enrolment.platform !== 'visionos') || typeof detail.intendedDeviceName !== 'string' || detail.intendedDeviceName.trim() === ''))
    throw ConsoleAPIError.invalidResponse()
  if ('removeManagement' in detail) {
    const removal = exactResponseRecord(detail.removeManagement, ['status', 'observedAt', 'reason', 'releaseUsable'])
    if (!mdmRemoveManagementStatuses.some(status => status === removal.status) ||
        (removal.status === 'not-requested' ? removal.observedAt !== null : !isTimestamp(removal.observedAt)) ||
        (removal.reason !== null && (typeof removal.reason !== 'string' || removal.reason === '')) ||
        typeof removal.releaseUsable !== 'boolean' || (removal.releaseUsable && (enrolment.ade || enrolment.state !== 'active'))) throw ConsoleAPIError.invalidResponse()
  }
  const inventory = exactResponseRecord(detail.inventory, ['status', 'items'])
  if (
    enrolment.enrolmentId !== expected ||
    typeof detail.personallyOwned !== 'boolean' ||
    detail.personallyOwned !== (enrolment.correlation === 'not-applicable') ||
    !['observed', 'unavailable'].includes(detail.declarativeStatus as string) ||
    !isMDMTypedDeviceFacts(detail.deviceFacts) ||
    !['observed', 'unavailable'].includes(inventory.status as string) ||
    !Array.isArray(inventory.items) ||
    !Array.isArray(detail.actions)
  )
    throw ConsoleAPIError.invalidResponse()
  const names = new Set<string>()
  for (const value of inventory.items) {
    const item = exactResponseRecord(value, [
      'name',
      'kind',
      'state',
      'value',
      'observedAt',
    ])
    if (
      typeof item.name !== 'string' ||
      !mdmFleetInventoryKinds.has(item.name) ||
      names.has(item.name) ||
      item.kind !== mdmFleetInventoryKinds.get(item.name) ||
      (item.state !== 'reported' && item.state !== 'invalid') ||
      !isMDMFleetInventoryValue(item.kind, item.state, item.value) ||
      !isTimestamp(item.observedAt)
    )
      throw ConsoleAPIError.invalidResponse()
    names.add(item.name)
  }
  parseMDMFleetEnrolmentActions(detail.actions, enrolment.state, enrolment.platform, choiceRead)
  if (
    detail.declarativeStatus === 'unavailable' &&
    (detail.deviceFacts as MDMTypedDeviceFacts).items.some(
      (item) =>
        item.state !== 'unreported' ||
        item.observedAt !== null ||
        item.reportId !== null ||
        item.value !== null,
    )
  )
    throw ConsoleAPIError.invalidResponse()
  if (inventory.status === 'unavailable' && inventory.items.length !== 0)
    throw ConsoleAPIError.invalidResponse()
  if (detail.lostMode !== null) parseMDMFleetLostMode(detail.lostMode, enrolment.state)
  if (detail.settingsCommands !== null) {
    if (enrolment.platform !== 'ios' && enrolment.platform !== 'macos' && enrolment.platform !== 'tvos' && enrolment.platform !== 'visionos') throw ConsoleAPIError.invalidResponse()
    parseMDMFleetSettingsCommands(detail.settingsCommands, enrolment.state, enrolment.platform)
  }
  parseMDMFleetChannelHold(detail.channelHold, enrolment.state)
  // Every platform but the Mac reports its apps in the installed-apps envelope.
  if ((detail.installedApplications === null) !== (enrolment.platform === null || enrolment.platform === 'macos')) throw ConsoleAPIError.invalidResponse()
  if (detail.installedApplications !== null) parseMDMInstalledApplications(detail.installedApplications)
  parseMDMDeviceCertificates(detail.certificates)
  // The reveal locator exists only for a Mac device enrolment.
  if ('fileVaultReveal' in detail) {
    const locator = responseRecord(detail.fileVaultReveal, ['deviceChannelId'], ['agentRevealApprovalAvailable'])
    if (enrolment.platform !== 'macos' || detail.personallyOwned !== false || !validFileVaultRevealLocator(locator.deviceChannelId) ||
      ('agentRevealApprovalAvailable' in locator && typeof locator.agentRevealApprovalAvailable !== 'boolean')) throw ConsoleAPIError.invalidResponse()
  }
  return detail as unknown as MDMFleetEnrolmentDetail
}

function parseMDMFleetEnrolmentActions(rawActions: unknown, state: string, platform: MDMFleetEnrolment['platform'], choiceRead: boolean): void {
  if (!Array.isArray(rawActions)) throw ConsoleAPIError.invalidResponse()
  const actions = new Set<string>()
  for (const value of rawActions) {
    const choiceKeys = ['wifiProfiles', 'profileWifiProfiles'] as const
    const item = responseRecord(value, ['action', 'available', 'reason'], choiceRead ? choiceKeys : [])
    if (
      typeof item.action !== 'string' ||
      ![
        'inventory',
        'declarative-sync',
        'restart',
        'shutdown',
        'lock',
        'erase',
        'clear-passcode',
        'return-to-service',
      ].includes(item.action) ||
      actions.has(item.action) ||
      typeof item.available !== 'boolean' ||
      (item.available
        ? item.reason !== null
        : typeof item.reason !== 'string' || item.reason === '') ||
      (state !== 'active' && item.available)
    )
      throw ConsoleAPIError.invalidResponse()
    for (const field of choiceKeys) {
      if (!(field in item)) continue
      const choices = item[field]
      if (item.action !== 'return-to-service' || !item.available || !Array.isArray(choices) || choices.length === 0) throw ConsoleAPIError.invalidResponse()
      const ids = new Set<string>()
      for (const value of choices as unknown[]) {
        // Reject unexpected fields without putting their names or values in logs.
        if (value === null || typeof value !== 'object' || Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
        const profile = value as Record<string, unknown>
        if (Object.keys(profile).length !== 2 || !isCanonicalUUID(profile.id) || typeof profile.name !== 'string' || profile.name.trim() === '' || ids.has(profile.id)) throw ConsoleAPIError.invalidResponse()
        ids.add(profile.id)
      }
    }
    actions.add(item.action)
  }
  // lock, erase and clear-passcode are present only for a role holding
  // device.destructive, and clear-passcode only for an iPhone or iPad; every
  // other action is always listed.
  if (
    !['inventory', 'declarative-sync', 'restart', 'shutdown', 'return-to-service'].every((action) => actions.has(action)) ||
    actions.has('lock') !== actions.has('erase') ||
    (actions.has('clear-passcode') && (platform !== 'ios' || !actions.has('lock')))
  )
    throw ConsoleAPIError.invalidResponse()
}

function parseMDMFleetEnrolmentEligibility(value: unknown, expected: string): MDMFleetEnrolmentEligibility {
  const detail = responseRecord(value, ['enrolment', 'actions', 'lostMode'], ['verifiedAgentDeviceId'])
  const enrolment = parseMDMFleetEnrolment(detail.enrolment)
  if (enrolment.enrolmentId !== expected || ('verifiedAgentDeviceId' in detail && (!isCanonicalUUID(detail.verifiedAgentDeviceId) || enrolment.platform !== 'macos' || enrolment.enrolmentType !== 'device' || enrolment.state !== 'active' || enrolment.correlation !== 'verified')))
    throw ConsoleAPIError.invalidResponse()
  parseMDMFleetEnrolmentActions(detail.actions, enrolment.state, enrolment.platform, false)
  if (detail.lostMode !== null) parseMDMFleetLostMode(detail.lostMode, enrolment.state)
  return detail as unknown as MDMFleetEnrolmentEligibility
}

function isUint64DecimalString(value: unknown): value is string {
  // Canonical decimal strings of equal length compare in numeric order.
  const maxUint64 = '18446744073709551615'
  return (
    typeof value === 'string' &&
    value.length <= maxUint64.length &&
    /^(0|[1-9][0-9]*)$/.test(value) &&
    (value.length < maxUint64.length || value <= maxUint64)
  )
}

// The reveal routes' own path locator bound: 1 to 255 UTF-8 bytes.
function validFileVaultRevealLocator(value: unknown): value is string {
  return typeof value === 'string' && value !== '' && new TextEncoder().encode(value).length <= 255
}

// Do not log unexpected response fields on the handle-bearing route.
function fileVaultApprovalRecord(value: unknown, fields: readonly string[]): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value) ||
    Object.keys(value).length !== fields.length || !fields.every((field) => Object.hasOwn(value, field))) throw ConsoleAPIError.invalidResponse()
  return value as Record<string, unknown>
}

function parseMDMFileVaultAgentRevealReview(value: unknown, enrolmentId: string, credentialId: string, reasonCode: MDMSecretRevealReasonCode): MDMFileVaultAgentRevealReview {
  const review = fileVaultApprovalRecord(value, ['reviewId', 'credentialId', 'credentialName', 'enrolmentId', 'deviceChannelId', 'reasonCode', 'prkGeneration', 'escrowedAt', 'lastConfirmedAt', 'expiresAt'])
  if (!isCanonicalUUID(review.reviewId) || review.credentialId !== credentialId || typeof review.credentialName !== 'string' || review.credentialName === '' ||
    review.enrolmentId !== enrolmentId || !validFileVaultRevealLocator(review.deviceChannelId) || review.reasonCode !== reasonCode ||
    typeof review.prkGeneration !== 'number' || !Number.isSafeInteger(review.prkGeneration) || review.prkGeneration < 1 ||
    !isUTCTimestamp(review.escrowedAt) || !isUTCTimestamp(review.lastConfirmedAt) || !isUTCTimestamp(review.expiresAt)) throw ConsoleAPIError.invalidResponse()
  return review as unknown as MDMFileVaultAgentRevealReview
}

// The key is never echoed into an error or a log: a malformed response is the
// generic invalid response. Only a current-key success for the requested
// channel parses; any previous-key field that is not null refuses. A queued or
// unanswered rotation keeps the current key revealable (rotation_pending).
const fileVaultRecoveryKeySyntax = /^[0-9A-Z]{4}(?:-[0-9A-Z]{4}){5}$/
const fileVaultRevealStates: ReadonlySet<string> = new Set(['stale', 'escrowed_verified', 'rotation_pending'])
function parseMDMFileVaultRecoveryKeyReveal(value: unknown, deviceChannelId: string): MDMFileVaultRecoveryKeyReveal {
  const reveal = exactResponseRecord(value, ['deviceChannelId', 'recoveryKey', 'prkGeneration', 'escrowedAt', 'state', 'previousRecoveryKey', 'previousGeneration'])
  if (
    reveal.deviceChannelId !== deviceChannelId || typeof reveal.recoveryKey !== 'string' || !fileVaultRecoveryKeySyntax.test(reveal.recoveryKey) ||
    typeof reveal.prkGeneration !== 'number' || !Number.isSafeInteger(reveal.prkGeneration) || reveal.prkGeneration < 1 ||
    !isTimestamp(reveal.escrowedAt) || !fileVaultRevealStates.has(reveal.state as string) ||
    reveal.previousRecoveryKey !== null || reveal.previousGeneration !== null
  )
    throw ConsoleAPIError.invalidResponse()
  return reveal as unknown as MDMFileVaultRecoveryKeyReveal
}
// The generated InstalledApplicationListItem response keys and value kinds.
const mdmInstalledApplicationKeys: Readonly<Record<string, 'string' | 'integer' | 'boolean'>> = {
  Identifier: 'string', ExternalVersionIdentifier: 'integer', DistributorIdentifier: 'string', Version: 'string', ShortVersion: 'string', Name: 'string', Path: 'string',
  BundleSize: 'integer', DynamicSize: 'integer', IsValidated: 'boolean', Installing: 'boolean', AppStoreVendable: 'boolean', DeviceBasedVPP: 'boolean', BetaApp: 'boolean',
  AdHocCodeSigned: 'boolean', HasUpdateAvailable: 'boolean', DownloadFailed: 'boolean', DownloadWaiting: 'boolean', DownloadPaused: 'boolean', DownloadCancelled: 'boolean',
  IsAppClip: 'boolean', Source: 'string',
}
const mdmInstalledApplicationOptional = Object.keys(mdmInstalledApplicationKeys).filter((key) => key !== 'Identifier')
function parseMDMInstalledApplications(value: unknown): void {
  const list = exactResponseRecord(value, ['status', 'observedAt', 'observedCount', 'items'])
  if (
    !['observed', 'invalid', 'unavailable'].includes(list.status as string) ||
    !Array.isArray(list.items) ||
    typeof list.observedCount !== 'number' || !Number.isSafeInteger(list.observedCount) || list.observedCount < 0 ||
    (list.status === 'unavailable' ? list.observedAt !== null || list.observedCount !== 0 : !isTimestamp(list.observedAt)) ||
    (list.status === 'observed' ? list.items.length > list.observedCount : list.items.length !== 0)
  )
    throw ConsoleAPIError.invalidResponse()
  const identifiers = new Set<unknown>()
  for (const entry of list.items) {
    const item = responseRecord(entry, ['Identifier'], mdmInstalledApplicationOptional)
    if (identifiers.has(item.Identifier)) throw ConsoleAPIError.invalidResponse()
    identifiers.add(item.Identifier)
    for (const [key, field] of Object.entries(item)) {
      const kind = mdmInstalledApplicationKeys[key]
      const valid = kind === 'integer' ? typeof field === 'number' && Number.isSafeInteger(field) : typeof field === kind
      if (!valid) throw ConsoleAPIError.invalidResponse()
    }
    if (item.Identifier === '') throw ConsoleAPIError.invalidResponse()
  }
}
const mdmCertificateKeys = ['source', 'identifier', 'state', 'commonName', 'subject', 'issuer', 'serialNumber', 'notBefore', 'notAfter', 'isIdentity', 'sha256', 'declarationIdentifier', 'expiry', 'observedAt']
const nullableText = (value: unknown): boolean => value === null || typeof value === 'string'
// A parsed certificate always has its validity and serial; an unreadable one
// has neither and no expiry.
function parseMDMDeviceCertificates(value: unknown): void {
  const list = exactResponseRecord(value, ['status', 'expiryWarningSeconds', 'evaluatedAt', 'truncated', 'items'])
  if (
    !['observed', 'unavailable'].includes(list.status as string) ||
    typeof list.truncated !== 'boolean' ||
    (list.status === 'unavailable' && list.truncated) ||
    typeof list.expiryWarningSeconds !== 'number' || !Number.isSafeInteger(list.expiryWarningSeconds) || list.expiryWarningSeconds < 1 ||
    !Array.isArray(list.items) ||
    (list.status === 'observed' ? !isTimestamp(list.evaluatedAt) : list.evaluatedAt !== null || list.items.length !== 0)
  )
    throw ConsoleAPIError.invalidResponse()
  const seen = new Set<string>()
  for (const entry of list.items) {
    const item = exactResponseRecord(entry, mdmCertificateKeys)
    const key = `${String(item.source)}/${String(item.identifier)}`
    const parsed = item.state === 'parsed'
    if (
      seen.has(key) ||
      !['certificate-list', 'declarative'].includes(item.source as string) ||
      typeof item.identifier !== 'string' || item.identifier === '' ||
      !['parsed', 'unreadable'].includes(item.state as string) ||
      ![item.commonName, item.subject, item.issuer, item.serialNumber, item.sha256, item.declarationIdentifier].every(nullableText) ||
      !(item.isIdentity === null || typeof item.isIdentity === 'boolean') ||
      !isTimestamp(item.observedAt) ||
      (parsed
        ? !isTimestamp(item.notBefore) || !isTimestamp(item.notAfter) || typeof item.serialNumber !== 'string' || !['expired', 'expiring', 'valid'].includes(item.expiry as string)
        : item.notBefore !== null || item.notAfter !== null || item.serialNumber !== null || item.expiry !== 'unknown')
    )
      throw ConsoleAPIError.invalidResponse()
    seen.add(key)
  }
}
// A retired enrolment has no hold; a checked-out one is always open; only a
// disabled enrolment (Authenticated, first TokenUpdate pending) can be waiting
// out the timed hold, which always names its end.
function parseMDMFleetChannelHold(value: unknown, state: string): void {
  if (value === null) {
    if (state !== 'retired') throw ConsoleAPIError.invalidResponse()
    return
  }
  const hold = exactResponseRecord(value, ['state', 'heldUntil'])
  if (
    state === 'retired' ||
    (hold.state === 'open' || hold.state === 'held'
      ? hold.heldUntil !== null
      : hold.state !== 'awaiting-token-update' ||
        state !== 'disabled' ||
        !isTimestamp(hold.heldUntil)) ||
    (state === 'checked-out' && hold.state !== 'open')
  )
    throw ConsoleAPIError.invalidResponse()
}
const mdmLostModeActions: readonly string[] = ['enable-lost-mode', 'play-lost-mode-sound', 'request-location', 'disable-lost-mode', 'read-location']
function parseMDMFleetLostMode(value: unknown, state: string): void {
  const lostMode = exactResponseRecord(value, ['actions', 'parked'])
  if (!Array.isArray(lostMode.actions) || !Array.isArray(lostMode.parked)) throw ConsoleAPIError.invalidResponse()
  const seen = new Set<string>()
  for (const entry of lostMode.actions) {
    const item = exactResponseRecord(entry, ['action', 'available', 'reason'])
    if (
      typeof item.action !== 'string' || !mdmLostModeActions.includes(item.action) || seen.has(item.action) ||
      typeof item.available !== 'boolean' ||
      (item.available ? item.reason !== null : typeof item.reason !== 'string' || item.reason === '') ||
      (state !== 'active' && item.available)
    )
      throw ConsoleAPIError.invalidResponse()
    seen.add(item.action)
  }
  for (const entry of lostMode.parked) {
    const item = exactResponseRecord(entry, ['commandUuid', 'command', 'parkedAt'])
    if (typeof item.commandUuid !== 'string' || item.commandUuid === '' || typeof item.command !== 'string' || item.command === '' || !isTimestamp(item.parkedAt))
      throw ConsoleAPIError.invalidResponse()
  }
}
const mobileSettingsItemActions: readonly string[] = ['device-name', 'time-zone', 'wallpaper', 'data-roaming', 'personal-hotspot', 'bluetooth']
const mobileOwnerSettingsActions: readonly string[] = [...mobileSettingsItemActions, 'refresh-cellular-plans', 'clear-restrictions-password']
// A Shared iPad adds its Settings items, and for an Owner its two user
// commands; each shape has its own length.
const sharedIPadSettingsItemActions: readonly string[] = ['app-analytics', 'diagnostic-submission', 'shared-device-configuration']
const mobileSettingsShapes: readonly (readonly string[])[] = [
  mobileSettingsItemActions,
  [...mobileSettingsItemActions, ...sharedIPadSettingsItemActions],
  mobileOwnerSettingsActions,
  [...mobileOwnerSettingsActions, ...sharedIPadSettingsItemActions, 'log-out-user', 'delete-user'],
]
function parseMDMFleetSettingsCommands(value: unknown, state: string, platform: 'ios' | 'macos' | 'tvos' | 'visionos'): void {
  const settings = exactResponseRecord(value, ['actions'])
  const actions = settings.actions
  if (!Array.isArray(actions)) throw ConsoleAPIError.invalidResponse()
  const allowed = platform !== 'ios' ? ['device-name'] : mobileSettingsShapes.find((shape) => shape.length === actions.length) ?? []
  if (actions.length !== allowed.length) throw ConsoleAPIError.invalidResponse()
  const seen = new Set<string>()
  for (const entry of actions) {
    const item = exactResponseRecord(entry, ['action', 'available', 'reason'])
    if (
      typeof item.action !== 'string' || !allowed.includes(item.action) || seen.has(item.action) ||
      typeof item.available !== 'boolean' ||
      (item.available ? item.reason !== null : typeof item.reason !== 'string' || item.reason === '') ||
      (state !== 'active' && item.available)
    )
      throw ConsoleAPIError.invalidResponse()
    seen.add(item.action)
  }
}
function parseMDMCommandCancellation(value: unknown, single: boolean): number {
  const { cancelledCount } = exactResponseRecord(value, ['cancelledCount'])
  if (!isCount(cancelledCount) || (single && cancelledCount !== 1))
    throw ConsoleAPIError.invalidResponse()
  return cancelledCount
}

const mdmCommandStates = ['queued', 'sent', 'acknowledged', 'failed', 'deferred', 'parked', 'expired', 'cancelled', 'requester-ended'] as const

export interface MDMCommandHistoryItem {
  readonly commandUuid: string
  readonly requestType: string
  readonly queuedAt: string
  readonly state: (typeof mdmCommandStates)[number]
  readonly failure: { readonly domain: string | null; readonly code: string | null; readonly reason: string } | null
}

export interface MDMCommandHistoryPage {
  readonly commands: readonly MDMCommandHistoryItem[]
  readonly nextCursor: string | null
}

function parseMDMCommandHistory(value: unknown, query?: { cursor: string } | { commandUuid: string }): MDMCommandHistoryPage {
  const page = exactResponseRecord(value, ['commands', 'nextCursor'])
  const selected = query && 'commandUuid' in query ? query.commandUuid : null
  const cursor = query && 'cursor' in query ? query.cursor : null
  if (!Array.isArray(page.commands) || !(page.nextCursor === null || isCanonicalUUID(page.nextCursor)) ||
      (cursor !== null && page.nextCursor === cursor) ||
      (selected !== null && (page.commands.length > 1 || page.nextCursor !== null)))
    throw ConsoleAPIError.invalidResponse()
  const commands = page.commands.map((value): MDMCommandHistoryItem => {
    const row = exactResponseRecord(value, ['commandUuid', 'requestType', 'queuedAt', 'state', 'failure'])
    const state = mdmCommandStates.find((state) => state === row.state)
    if (typeof row.commandUuid !== 'string' || row.commandUuid === '' ||
        (selected !== null && row.commandUuid !== selected) ||
        typeof row.requestType !== 'string' || row.requestType === '' ||
        typeof row.queuedAt !== 'string' || !isTimestamp(row.queuedAt) || state === undefined ||
        (row.failure === null) === (state === 'failed'))
      throw ConsoleAPIError.invalidResponse()
    let failure: MDMCommandHistoryItem['failure'] = null
    if (row.failure !== null) {
      const detail = exactResponseRecord(row.failure, ['domain', 'code', 'reason'])
      if (!(detail.domain === null || (typeof detail.domain === 'string' && /^([A-Za-z][A-Za-z0-9.]{0,63}ErrorDomain|other)$/.test(detail.domain))) ||
          !(detail.code === null || (typeof detail.code === 'string' && /^-?[0-9]+$/.test(detail.code))) ||
          typeof detail.reason !== 'string' || detail.reason === '')
        throw ConsoleAPIError.invalidResponse()
      failure = { domain: detail.domain, code: detail.code, reason: detail.reason }
    }
    return { commandUuid: row.commandUuid, requestType: row.requestType, queuedAt: row.queuedAt, state, failure }
  })
  return { commands, nextCursor: page.nextCursor }
}

function parseMDMLostModeReceipt(value: unknown, enrolmentId: string, command: string): string {
  const receipt = exactResponseRecord(value, ['enrolmentId', 'commandUuid', 'command', 'state', 'requestedAt'])
  if (receipt.enrolmentId !== enrolmentId || receipt.command !== command || receipt.state !== 'queued' || typeof receipt.commandUuid !== 'string' || !isCanonicalUUID(receipt.commandUuid) || !isTimestamp(receipt.requestedAt))
    throw ConsoleAPIError.invalidResponse()
  return receipt.commandUuid
}
function parseMDMSettingsCommandReceipt(value: unknown, enrolmentId: string, command: string, item: string | null): string {
  const receipt = exactResponseRecord(value, ['enrolmentId', 'commandUuid', 'command', 'item', 'state', 'requestedAt'])
  if (receipt.enrolmentId !== enrolmentId || receipt.command !== command || receipt.item !== item || receipt.state !== 'queued' || typeof receipt.commandUuid !== 'string' || !isCanonicalUUID(receipt.commandUuid) || !isTimestamp(receipt.requestedAt))
    throw ConsoleAPIError.invalidResponse()
  return receipt.commandUuid
}
const mdmDeclarationsToken = /^[0-9a-f]{64}$/
function parseMDMDeclarativeSyncReceipt(value: unknown, enrolmentId: string): string {
  const receipt = exactResponseRecord(value, ['enrolmentId', 'commandUuid', 'requestedAt', 'declarationsToken', 'state'])
  if (receipt.enrolmentId !== enrolmentId || receipt.state !== 'queued' || typeof receipt.commandUuid !== 'string' || !isCanonicalUUID(receipt.commandUuid) || !isTimestamp(receipt.requestedAt) || typeof receipt.declarationsToken !== 'string' || !mdmDeclarationsToken.test(receipt.declarationsToken))
    throw ConsoleAPIError.invalidResponse()
  return receipt.commandUuid
}
function parseMDMDestructiveReceipt(value: unknown, enrolmentId: string, command: string): string {
  const receipt = exactResponseRecord(value, ['enrolmentId', 'commandUuid', 'command', 'state', 'requestedAt'])
  if (receipt.enrolmentId !== enrolmentId || receipt.command !== command || receipt.state !== 'queued' || typeof receipt.commandUuid !== 'string' || !isCanonicalUUID(receipt.commandUuid) || !isTimestamp(receipt.requestedAt))
    throw ConsoleAPIError.invalidResponse()
  return receipt.commandUuid
}
const mdmActivationLockCustodies: readonly string[] = ['not-watched', 'pending', 'escrowed', 'missed', 'missed-baseline', 'exhausted']
function parseMDMActivationLockStatus(value: unknown, enrolmentId: string): MDMActivationLockStatus {
  const status = responseRecord(value, ['enrolmentId', 'custody', 'platform', 'windowStartedAt', 'windowEndsAt', 'lastRequestedAt', 'missedAt', 'escrowedAt', 'escrowCurrent', 'activationLockEnabled', 'activationLockObservedAt', 'macObservation'], ['serverCode', 'serverEligible', 'serverUnavailable'])
  if (status.serverEligible !== undefined && typeof status.serverEligible !== 'boolean') throw ConsoleAPIError.invalidResponse()
  if (status.serverUnavailable !== undefined && (!mdmActivationLockServerUnavailableReasons.includes(status.serverUnavailable as MDMActivationLockServerUnavailable) || status.serverEligible === true)) throw ConsoleAPIError.invalidResponse()
  if (status.serverCode !== undefined) {
    const code = exactResponseRecord(status.serverCode, ['confirmationId', 'outcome', 'escrowCurrent'])
    if (typeof code.confirmationId !== 'string' || !isCanonicalUUID(code.confirmationId) || typeof code.outcome !== 'string' || !['pending', 'enabled', 'refused', 'unknown'].includes(code.outcome) || typeof code.escrowCurrent !== 'boolean' ||
      (status.serverEligible === true && (code.outcome !== 'unknown' || !code.escrowCurrent))) throw ConsoleAPIError.invalidResponse()
  }
  if (
    status.enrolmentId !== enrolmentId || typeof status.custody !== 'string' || !mdmActivationLockCustodies.includes(status.custody) ||
    !(status.platform === null || status.platform === 'ios' || status.platform === 'macos') ||
    ![status.windowStartedAt, status.windowEndsAt, status.lastRequestedAt, status.missedAt, status.escrowedAt, status.activationLockObservedAt].every(isNullableTimestamp) ||
    typeof status.escrowCurrent !== 'boolean' || (status.escrowCurrent && status.escrowedAt === null) ||
    !(status.activationLockEnabled === null || typeof status.activationLockEnabled === 'boolean') ||
    (status.activationLockEnabled === null) !== (status.activationLockObservedAt === null) ||
    (status.windowStartedAt === null) !== (status.windowEndsAt === null)
  )
    throw ConsoleAPIError.invalidResponse()
  if (status.macObservation !== null) {
    const mac = exactResponseRecord(status.macObservation, ['state', 'source', 'observedAt'])
    const observed = (mac.state === 'locked' || mac.state === 'unlocked') && mac.source === 'apple-business' && isTimestamp(mac.observedAt)
    const unobserved = (mac.state === 'unknown' || mac.state === 'unsupported' || mac.state === 'not-applicable') && mac.source === null && mac.observedAt === null
    if ((!observed && !unobserved) || status.activationLockEnabled !== null)
      throw ConsoleAPIError.invalidResponse()
  }
  return status as unknown as MDMActivationLockStatus
}
// The code is never echoed into an error or a log: a malformed response is
// refused as invalid without describing its value.
function parseMDMActivationLockReveal(value: unknown, enrolmentId: string): MDMActivationLockReveal {
  const reveal = exactResponseRecord(value, ['enrolmentId', 'bypassCode', 'escrowedAt', 'escrowCurrent'])
  if (reveal.enrolmentId !== enrolmentId || typeof reveal.bypassCode !== 'string' || reveal.bypassCode === '' || !isTimestamp(reveal.escrowedAt) || typeof reveal.escrowCurrent !== 'boolean')
    throw ConsoleAPIError.invalidResponse()
  return reveal as unknown as MDMActivationLockReveal
}
function parseMDMActivationLockPolicyReceipt(value: unknown, enrolmentId: string, allowedWhileSupervised: boolean): string {
  const receipt = exactResponseRecord(value, ['enrolmentId', 'commandUuid', 'allowedWhileSupervised', 'state', 'requestedAt'])
  if (receipt.enrolmentId !== enrolmentId || receipt.allowedWhileSupervised !== allowedWhileSupervised || receipt.state !== 'queued' || !isCanonicalUUID(receipt.commandUuid) || !isTimestamp(receipt.requestedAt))
    throw ConsoleAPIError.invalidResponse()
  return receipt.commandUuid
}
function isMDMRecoveryLockReadiness(value: unknown): boolean {
  const readiness = exactResponseRecord(value, ['credential', 'ready'])
  return typeof readiness.credential === 'string' && (mdmRecoveryLockReadinessCredentials as readonly string[]).includes(readiness.credential) &&
    typeof readiness.ready === 'boolean' && readiness.ready === (readiness.credential === 'current')
}
function isMDMRecoveryLockCredential(value: unknown): boolean {
  const credential = exactResponseRecord(value, ['credentialId', 'operation', 'state', 'generationCurrent', 'revealable', 'requestedAt', 'resolvedAt'])
  return isCanonicalUUID(credential.credentialId) &&
    typeof credential.operation === 'string' && (mdmRecoveryLockVersionOperations as readonly string[]).includes(credential.operation) &&
    typeof credential.state === 'string' && (mdmRecoveryLockStates as readonly string[]).includes(credential.state) &&
    typeof credential.generationCurrent === 'boolean' && typeof credential.revealable === 'boolean' &&
    isTimestamp(credential.requestedAt) && isNullableTimestamp(credential.resolvedAt)
}
// The server lists every version the device may still hold (up to 256) and then the newest 20 of the rest
// (recoverylock.MaximumStatusCredentials, which the OpenAPI document publishes as maxItems).
const mdmRecoveryLockStatusCredentialLimit = 256 + 20
function parseMDMRecoveryLockStatus(value: unknown, enrolmentId: string): MDMRecoveryLockStatus {
  const status = exactResponseRecord(value, ['enrolmentId', 'support', 'reason', 'enabled', 'observedAt', 'readiness', 'credentials'])
  if (
    status.enrolmentId !== enrolmentId || typeof status.support !== 'string' || !(mdmRecoveryLockSupports as readonly string[]).includes(status.support) ||
    !isNullableString(status.reason) || !isNullableBoolean(status.enabled) || !isNullableTimestamp(status.observedAt) ||
    (status.enabled === null) !== (status.observedAt === null) ||
    !isMDMRecoveryLockReadiness(status.readiness) ||
    !Array.isArray(status.credentials) || status.credentials.length > mdmRecoveryLockStatusCredentialLimit || !status.credentials.every(isMDMRecoveryLockCredential)
  )
    throw ConsoleAPIError.invalidResponse()
  return status as unknown as MDMRecoveryLockStatus
}
// A receipt answers the request it was sent for: its operation matches, and it
// starts a new set, rotation or clear pending, or a verification or adoption
// verifying. A verify names the version it re-checks.
function parseMDMRecoveryLockReceipt(value: unknown, enrolmentId: string, change: MDMRecoveryLockChange): MDMRecoveryLockReceipt {
  const receipt = exactResponseRecord(value, ['enrolmentId', 'credentialId', 'commandUuid', 'operation', 'state', 'requestedAt'])
  const verifying = change.operation === 'verify' || change.operation === 'adopt'
  if (
    receipt.enrolmentId !== enrolmentId || !isCanonicalUUID(receipt.credentialId) || !isCanonicalUUID(receipt.commandUuid) ||
    receipt.operation !== change.operation || receipt.state !== (verifying ? 'verifying' : 'pending') || !isTimestamp(receipt.requestedAt) ||
    (change.operation === 'verify' && receipt.credentialId !== change.credentialId)
  )
    throw ConsoleAPIError.invalidResponse()
  return receipt as unknown as MDMRecoveryLockReceipt
}
// The password is never echoed into an error or a log: a malformed response is
// refused as invalid without describing its value.
function parseMDMRecoveryLockReveal(value: unknown, enrolmentId: string, credentialId: string): MDMRecoveryLockReveal {
  const reveal = exactResponseRecord(value, ['enrolmentId', 'credentialId', 'password', 'state', 'generationCurrent'])
  if (
    reveal.enrolmentId !== enrolmentId || reveal.credentialId !== credentialId || typeof reveal.password !== 'string' || reveal.password === '' || reveal.password.length > 64 ||
    typeof reveal.state !== 'string' || !['pending', 'verifying', 'current', 'uncertain', 'retiring'].includes(reveal.state) || typeof reveal.generationCurrent !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return reveal as unknown as MDMRecoveryLockReveal
}
const localAdminShortName = /^[a-z][a-z0-9._-]{0,30}$/
function isMDMLocalAdminAccount(value: unknown): boolean {
  const account = exactResponseRecord(value, ['adminShortName', 'adminFullName', 'adminHidden', 'primaryAccount'])
  return typeof account.adminShortName === 'string' && localAdminShortName.test(account.adminShortName) &&
    (account.adminFullName === null || (typeof account.adminFullName === 'string' && account.adminFullName !== '' && account.adminFullName.length <= 128)) &&
    typeof account.adminHidden === 'boolean' &&
    typeof account.primaryAccount === 'string' && (mdmLocalAdminPrimaryAccounts as readonly string[]).includes(account.primaryAccount)
}
function isMDMLocalAdminPolicy(value: unknown): boolean {
  const policy = exactResponseRecord(value, ['adminShortName', 'adminFullName', 'adminHidden', 'primaryAccount', 'rotationIntervalDays'])
  const { rotationIntervalDays, ...account } = policy
  return Number.isInteger(rotationIntervalDays) && (rotationIntervalDays as number) >= 1 && (rotationIntervalDays as number) <= 365 && isMDMLocalAdminAccount(account)
}
function isMDMLocalAdminConflict(value: unknown): boolean {
  const conflict = exactResponseRecord(value, ['enrolmentId', 'reason'])
  return isCanonicalUUID(conflict.enrolmentId) && conflict.reason === 'short-name-exists'
}
function parseMDMLocalAdminProfile(value: unknown): MDMLocalAdminProfile {
  const profile = exactResponseRecord(value, ['serverId', 'profileUuid', 'profileName', 'awaitDeviceConfigured', 'policy', 'revision', 'updatedAt', 'conflicts', 'lateReleaseCount'])
  if (
    typeof profile.serverId !== 'string' || profile.serverId === '' || typeof profile.profileUuid !== 'string' || profile.profileUuid === '' ||
    typeof profile.profileName !== 'string' || typeof profile.awaitDeviceConfigured !== 'boolean' ||
    (profile.policy !== null && !isMDMLocalAdminPolicy(profile.policy)) || !isNullableTimestamp(profile.updatedAt) ||
    (profile.policy === null) !== (profile.updatedAt === null) ||
    !Number.isSafeInteger(profile.revision) || (profile.revision as number) < 0 || (profile.policy === null) !== (profile.revision === 0) ||
    !Array.isArray(profile.conflicts) || !profile.conflicts.every(isMDMLocalAdminConflict) ||
    (profile.policy === null && profile.conflicts.length > 0) ||
    !Number.isSafeInteger(profile.lateReleaseCount) || (profile.lateReleaseCount as number) < 0 ||
    (profile.policy === null && profile.lateReleaseCount !== 0)
  )
    throw ConsoleAPIError.invalidResponse()
  return profile as unknown as MDMLocalAdminProfile
}
function parseMDMLocalAdminPolicies(value: unknown): readonly MDMLocalAdminProfile[] {
  const read = exactResponseRecord(value, ['profiles'])
  if (!Array.isArray(read.profiles)) throw ConsoleAPIError.invalidResponse()
  return read.profiles.map(parseMDMLocalAdminProfile)
}
// A save answers the profile and policy it was sent for, at the next revision.
function parseMDMLocalAdminSaved(value: unknown, sent: MDMLocalAdminPolicySave): MDMLocalAdminProfile {
  const saved = parseMDMLocalAdminProfile(value)
  const policy = saved.policy
  if (
    saved.serverId !== sent.serverId || saved.profileUuid !== sent.profileUuid || policy === null || !saved.awaitDeviceConfigured ||
    saved.revision !== sent.expectedRevision + 1 ||
    policy.adminShortName !== sent.adminShortName || policy.adminFullName !== sent.adminFullName || policy.adminHidden !== sent.adminHidden ||
    policy.primaryAccount !== sent.primaryAccount || policy.rotationIntervalDays !== sent.rotationIntervalDays
  )
    throw ConsoleAPIError.invalidResponse()
  return saved
}
function isMDMLocalAdminCredential(value: unknown): boolean {
  const credential = exactResponseRecord(value, ['credentialId', 'operation', 'state', 'generationCurrent', 'revealable', 'requestedAt', 'resolvedAt'])
  return isCanonicalUUID(credential.credentialId) &&
    typeof credential.operation === 'string' && (mdmLocalAdminOperations as readonly string[]).includes(credential.operation) &&
    typeof credential.state === 'string' && (mdmLocalAdminStates as readonly string[]).includes(credential.state) &&
    typeof credential.generationCurrent === 'boolean' && credential.revealable === (credential.state !== 'failed') &&
    isTimestamp(credential.requestedAt) && isNullableTimestamp(credential.resolvedAt)
}
function parseMDMLocalAdminStatus(value: unknown, enrolmentId: string): MDMLocalAdminStatus {
  const status = exactResponseRecord(value, ['enrolmentId', 'account', 'currentCredentialId', 'rotationDueAt', 'rotationDue', 'rotationBlockedReason', 'credentials'])
  if (
    status.enrolmentId !== enrolmentId || (status.account !== null && !isMDMLocalAdminAccount(status.account)) ||
    (status.currentCredentialId !== null && !isCanonicalUUID(status.currentCredentialId)) ||
    !isNullableTimestamp(status.rotationDueAt) || typeof status.rotationDue !== 'boolean' || (status.rotationDue && status.rotationDueAt === null) ||
    (status.rotationBlockedReason !== null && !(typeof status.rotationBlockedReason === 'string' && (mdmLocalAdminRotationBlocks as readonly string[]).includes(status.rotationBlockedReason))) ||
    !Array.isArray(status.credentials) || !status.credentials.every(isMDMLocalAdminCredential) ||
    // The current version is always listed, so it can always be revealed.
    (status.currentCredentialId !== null && !status.credentials.some((credential) =>
      (credential as { credentialId: unknown; state: unknown }).credentialId === status.currentCredentialId &&
      (credential as { credentialId: unknown; state: unknown }).state === 'current'))
  )
    throw ConsoleAPIError.invalidResponse()
  return status as unknown as MDMLocalAdminStatus
}
function parseMDMLocalAdminReceipt(value: unknown, enrolmentId: string): MDMLocalAdminReceipt {
  const receipt = exactResponseRecord(value, ['enrolmentId', 'credentialId', 'commandUuid', 'operation', 'state', 'requestedAt'])
  if (
    receipt.enrolmentId !== enrolmentId || !isCanonicalUUID(receipt.credentialId) || !isCanonicalUUID(receipt.commandUuid) ||
    receipt.operation !== 'rotate' || receipt.state !== 'pending' || !isTimestamp(receipt.requestedAt)
  )
    throw ConsoleAPIError.invalidResponse()
  return receipt as unknown as MDMLocalAdminReceipt
}
// The password is never echoed into an error or a log.
function parseMDMLocalAdminReveal(value: unknown, enrolmentId: string, credentialId: string): MDMLocalAdminReveal {
  const reveal = exactResponseRecord(value, ['enrolmentId', 'credentialId', 'adminShortName', 'password', 'state', 'generationCurrent'])
  if (
    reveal.enrolmentId !== enrolmentId || reveal.credentialId !== credentialId ||
    typeof reveal.adminShortName !== 'string' || !localAdminShortName.test(reveal.adminShortName) ||
    typeof reveal.password !== 'string' || reveal.password === '' || reveal.password.length > 64 ||
    typeof reveal.state !== 'string' || !['pending', 'current', 'uncertain', 'superseded'].includes(reveal.state) || typeof reveal.generationCurrent !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return reveal as unknown as MDMLocalAdminReveal
}
function isFiniteNumberOrNull(value: unknown): boolean {
  return value === null || (typeof value === 'number' && Number.isFinite(value))
}
function parseMDMLocationRead(value: unknown): MDMLocation | null {
  const read = exactResponseRecord(value, ['location'])
  if (read.location === null) return null
  const location = exactResponseRecord(read.location, ['latitude', 'longitude', 'horizontalAccuracy', 'verticalAccuracy', 'altitude', 'speed', 'course', 'reportedAt', 'receivedAt', 'retainedUntil'])
  if (
    typeof location.latitude !== 'number' || !Number.isFinite(location.latitude) || location.latitude < -90 || location.latitude > 90 ||
    typeof location.longitude !== 'number' || !Number.isFinite(location.longitude) || location.longitude < -180 || location.longitude > 180 ||
    ![location.horizontalAccuracy, location.verticalAccuracy, location.altitude, location.speed, location.course].every(isFiniteNumberOrNull) ||
    !(location.reportedAt === null || isTimestamp(location.reportedAt)) || !isTimestamp(location.receivedAt) || !isTimestamp(location.retainedUntil)
  )
    throw ConsoleAPIError.invalidResponse()
  return location as unknown as MDMLocation
}
function isMDMFleetInventoryValue(
  kind: unknown,
  state: string,
  value: unknown,
): boolean {
  if (kind === 'subscriptions') return isMDMFleetSubscriptions(value, state)
  if (state !== 'reported') return false
  if (kind === 'gigabytes')
    return typeof value === 'number' && Number.isFinite(value) && value >= 0
  if (kind === 'number')
    return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1
  if (kind === 'date') return isUTCTimestamp(value)
  return typeof value === kind
}
const mdmFleetInventoryKinds = new Map<string, string>([
  ['ServiceSubscriptions', 'subscriptions'],
  ['DeviceCapacity', 'gigabytes'],
  ['AvailableDeviceCapacity', 'gigabytes'],
  ['BatteryLevel', 'number'],
  ['LastCloudBackupDate', 'date'],
  ['IsCloudBackupEnabled', 'boolean'],
  ...[
    'Model',
    'ModelName',
    'OSVersion',
    'BuildVersion',
    'ProductName',
    'DeviceName',
    'WiFiMAC',
    'BluetoothMAC',
    'EthernetMAC',
    'HostName',
    'LocalHostName',
    'TimeZone',
  ].map((key) => [key, 'string'] as const),
  ...[
    'IsSupervised',
    'IsMDMLostModeEnabled',
    'IsActivationLockEnabled',
    'IsMultiUser',
    'IsNetworkTethered',
    'DataRoamingEnabled',
    'PersonalHotspotEnabled',
  ].map((key) => [key, 'boolean'] as const),
])
function isMDMFleetSubscriptions(value: unknown, state: unknown): boolean {
  const document = exactResponseRecord(value, ['schemaVersion', 'state', 'items'])
  if (document.schemaVersion !== 1 || document.state !== state) return false
  if (state === 'invalid') return document.items === null
  if (state !== 'reported' || !Array.isArray(document.items)) return false
  return document.items.every((item) => {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) return false
    return Object.entries(item).every(([key, field]) => mdmSubscriptionFields.get(key) === typeof field)
  })
}
const mdmSubscriptionFields = new Map([
 ...['CarrierSettingsVersion', 'CurrentCarrierNetwork', 'SubscriberCarrierNetwork', 'CurrentMCC', 'CurrentMNC', 'Slot'].map((key) => [key, 'string'] as const),
 ...['IsDataPreferred', 'IsRoaming', 'IsVoicePreferred'].map((key) => [key, 'boolean'] as const),
])
function parseMDMInventoryDelivery(value: unknown): string {
  const delivery = exactResponseRecord(value, [
    'commandUuid',
    'requestType',
    'expiresAt',
  ])
  if (
    !isCanonicalUUID(delivery.commandUuid) ||
    delivery.requestType !== 'DeviceInformation' ||
    !isTimestamp(delivery.expiresAt)
  )
    throw ConsoleAPIError.invalidResponse()
  return delivery.commandUuid
}

const canonicalBase64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const sha256Hex = /^[0-9a-f]{64}$/

function parseMDMEnrolmentProfileIssue(value: unknown, requested: MDMEnrolmentProfilePlatform): MDMEnrolmentProfileIssue {
  const issue = exactResponseRecord(value, [
    'schemaVersion',
    'delivery',
    'platform',
    'receipt',
    'profile',
  ])
  const receipt = exactResponseRecord(issue.receipt, [
    'issuanceId',
    'issuedByOwnerUserId',
    'issuedAt',
    'expiresAt',
    'profileUuid',
    'mdmUuid',
    'scepUuid',
    'profileSha256',
    'accessRights',
  ])
  if (
    issue.schemaVersion !== 1 ||
    issue.delivery !== 'issued' ||
    issue.platform !== requested ||
    typeof issue.profile !== 'string' ||
    issue.profile.length < 4 ||
    issue.profile.length > 1_398_104 ||
    !canonicalBase64.test(issue.profile) ||
    !isCanonicalUUID(receipt.issuanceId) ||
    !isCanonicalUUID(receipt.issuedByOwnerUserId) ||
    !isTimestamp(receipt.issuedAt) ||
    !isTimestamp(receipt.expiresAt) ||
    !isCanonicalUUID(receipt.profileUuid) ||
    !isCanonicalUUID(receipt.mdmUuid) ||
    !isCanonicalUUID(receipt.scepUuid) ||
    typeof receipt.profileSha256 !== 'string' ||
    !sha256Hex.test(receipt.profileSha256) ||
    receipt.accessRights !== 8191
  )
    throw ConsoleAPIError.invalidResponse()
  return issue as unknown as MDMEnrolmentProfileIssue
}

const issuedProfileStates: readonly unknown[] = ['unused', 'used', 'expired', 'withdrawn']

function parseMDMIssuedEnrolmentProfiles(value: unknown): readonly MDMIssuedEnrolmentProfile[] {
  const body = exactResponseRecord(value, ['schemaVersion', 'profiles'])
  if (body.schemaVersion !== 1 || !Array.isArray(body.profiles)) throw ConsoleAPIError.invalidResponse()
  let retrySeen = false
  for (const item of body.profiles) {
    const row = responseRecord(item, [
      'issuanceId',
      'issuedAt',
      'expiresAt',
      'state',
      'issuedByOwnerUserId',
      'issuedByOwnerName',
      'credential',
    ], ['retryNotBefore'])
    if (
      !isCanonicalUUID(row.issuanceId) ||
      !isTimestamp(row.issuedAt) ||
      !isTimestamp(row.expiresAt) ||
      !issuedProfileStates.includes(row.state) ||
      !isCanonicalUUID(row.issuedByOwnerUserId) ||
      (row.issuedByOwnerName !== null && typeof row.issuedByOwnerName !== 'string')
    )
      throw ConsoleAPIError.invalidResponse()
    if ('retryNotBefore' in row) {
      if (retrySeen || row.state !== 'used' || row.credential !== null || !isUTCTimestamp(row.retryNotBefore) || Date.parse(row.retryNotBefore) <= Date.parse(row.issuedAt))
        throw ConsoleAPIError.invalidResponse()
      retrySeen = true
    }
    if (row.credential === null) continue
    const credential = exactResponseRecord(row.credential, ['id', 'name'])
    if (!isCanonicalUUID(credential.id) || typeof credential.name !== 'string')
      throw ConsoleAPIError.invalidResponse()
  }
  return body.profiles as unknown as readonly MDMIssuedEnrolmentProfile[]
}

// The server accepts one visible ASCII value of 16 to 128 characters with no
// comma or space for the lifecycle Idempotency-Key.
function isLifecycleIdempotencyKey(value: unknown): value is string {
  return typeof value === 'string' && /^[\x21-\x2b\x2d-\x7e]{16,128}$/.test(value)
}

function parseMDMRemoveManagementReceipt(value: unknown, enrolmentId: string): string {
  const receipt = exactResponseRecord(value, ['enrolmentId', 'commandUuid', 'command', 'state', 'requestedAt'])
  if (receipt.enrolmentId !== enrolmentId || !isCanonicalUUID(receipt.commandUuid) || receipt.command !== 'RemoveManagement' || receipt.state !== 'queued' || !isTimestamp(receipt.requestedAt)) throw ConsoleAPIError.invalidResponse()
  return receipt.commandUuid
}

function isACMEReplacementRevision(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value) && /[1-9a-f]/.test(value)
}

function parseMDMACMEReplacementReceipt(value: unknown): string {
  const receipt = exactResponseRecord(value, ['schemaVersion', 'commandId'])
  if (receipt.schemaVersion !== 1 || !isCanonicalUUID(receipt.commandId)) throw ConsoleAPIError.invalidResponse()
  return receipt.commandId
}

function parseMDMEnrolmentChannelRelease(value: unknown, expectedEnrolmentId: string): MDMEnrolmentChannelRelease {
  const release = exactResponseRecord(value, ['schemaVersion', 'receipt'])
  const receipt = exactResponseRecord(release.receipt, [
    'releaseId',
    'releasedByOwnerUserId',
    'releasedAt',
    'targetEnrolmentId',
    'enrolmentCount',
    'publicState',
  ])
  if (
    release.schemaVersion !== 1 ||
    !isCanonicalUUID(receipt.releaseId) ||
    !isCanonicalUUID(receipt.releasedByOwnerUserId) ||
    !isUTCTimestamp(receipt.releasedAt) ||
    receipt.targetEnrolmentId !== expectedEnrolmentId ||
    !isPositiveCount(receipt.enrolmentCount) ||
    receipt.enrolmentCount > 1024 ||
    receipt.publicState !== 'released'
  )
    throw ConsoleAPIError.invalidResponse()
  return release as unknown as MDMEnrolmentChannelRelease
}

function parseMDMEnrolmentHoldEnd(value: unknown, expectedIssuanceId: string): MDMEnrolmentHoldEnd {
  const ended = exactResponseRecord(value, ['schemaVersion', 'receipt'])
  const receipt = exactResponseRecord(ended.receipt, [
    'holdEndId',
    'endedByOwnerUserId',
    'endedAt',
    'targetIssuanceId',
    'identityCount',
    'publicState',
  ])
  if (
    ended.schemaVersion !== 1 ||
    !isCanonicalUUID(receipt.holdEndId) ||
    !isCanonicalUUID(receipt.endedByOwnerUserId) ||
    !isUTCTimestamp(receipt.endedAt) ||
    receipt.targetIssuanceId !== expectedIssuanceId ||
    !isPositiveCount(receipt.identityCount) ||
    receipt.identityCount > 1024 ||
    receipt.publicState !== 'ended'
  )
    throw ConsoleAPIError.invalidResponse()
  return ended as unknown as MDMEnrolmentHoldEnd
}

function parseMDMEnrolmentRetirement(value: unknown, expectedEnrolmentId: string): MDMEnrolmentRetirement {
  const retirement = exactResponseRecord(value, ['schemaVersion', 'receipt'])
  const receipt = exactResponseRecord(retirement.receipt, [
    'retirementId',
    'retiredByOwnerUserId',
    'retiredAt',
    'targetEnrolmentId',
    'enrolmentIds',
    'publicState',
    'identityDisposition',
    'identityCount',
    'lineageCount',
    'parkedCommandCount',
  ])
  const ids = receipt.enrolmentIds
  if (
    retirement.schemaVersion !== 1 ||
    !isCanonicalUUID(receipt.retirementId) ||
    !isCanonicalUUID(receipt.retiredByOwnerUserId) ||
    !isUTCTimestamp(receipt.retiredAt) ||
    receipt.targetEnrolmentId !== expectedEnrolmentId ||
    !Array.isArray(ids) ||
    ids.length < 1 ||
    ids.length > 1024 ||
    !ids.every((id, index) => isCanonicalUUID(id) && (index === 0 || (ids[index - 1] as string) < id)) ||
    !ids.includes(expectedEnrolmentId) ||
    receipt.publicState !== 'retired' ||
    receipt.identityDisposition !== 'retired-enrolment-denied' ||
    !isPositiveCount(receipt.identityCount) ||
    receipt.identityCount > 4096 ||
    !isPositiveCount(receipt.lineageCount) ||
    receipt.lineageCount > 4096 ||
    !isCount(receipt.parkedCommandCount)
  )
    throw ConsoleAPIError.invalidResponse()
  return retirement as unknown as MDMEnrolmentRetirement
}

function parseMDMInactiveRetirementSettings(value: unknown): MDMInactiveRetirementSettingsRead {
  const read = exactResponseRecord(value, ['schemaVersion', 'settings', 'minimumDays', 'maximumDays'])
  const settings = exactResponseRecord(read.settings, ['thresholdDays', 'excludedGroupIds', 'revision', 'updatedAt', 'updatedByOwnerUserId'])
  const groups = settings.excludedGroupIds
  if (
    read.schemaVersion !== 1 ||
    !isPositiveCount(read.minimumDays) ||
    !isPositiveCount(read.maximumDays) ||
    read.minimumDays > read.maximumDays ||
    !isCount(settings.thresholdDays) ||
    (settings.thresholdDays !== 0 && (settings.thresholdDays < read.minimumDays || settings.thresholdDays > read.maximumDays)) ||
    !Array.isArray(groups) ||
    !groups.every((id, index) => isCanonicalUUID(id) && (index === 0 || (groups[index - 1] as string) < id)) ||
    !isCount(settings.revision) ||
    !isNullableUTCTimestamp(settings.updatedAt) ||
    !(settings.updatedByOwnerUserId === null || isCanonicalUUID(settings.updatedByOwnerUserId)) ||
    (settings.revision === 0
      ? settings.updatedAt !== null || settings.updatedByOwnerUserId !== null
      : settings.updatedAt === null || settings.updatedByOwnerUserId === null)
  )
    throw ConsoleAPIError.invalidResponse()
  return read as unknown as MDMInactiveRetirementSettingsRead
}

function parseMDMInactiveRetirementCandidates(value: unknown): MDMInactiveRetirementCandidates {
  const list = exactResponseRecord(value, ['schemaVersion', 'enabled', 'thresholdDays', 'evaluatedAt', 'cutoff', 'candidates', 'truncated', 'withheldUnprovenMembership'])
  const candidates = list.candidates
  if (
    list.schemaVersion !== 1 ||
    typeof list.enabled !== 'boolean' ||
    !isCount(list.thresholdDays) ||
    !isUTCTimestamp(list.evaluatedAt) ||
    !isNullableUTCTimestamp(list.cutoff) ||
    list.enabled !== (list.cutoff !== null) ||
    list.enabled !== (list.thresholdDays > 0) ||
    !Array.isArray(candidates) ||
    (!list.enabled && candidates.length > 0) ||
    !candidates.every(isMDMInactiveRetirementCandidate) ||
    new Set(candidates.map((candidate) => (candidate as { enrolmentId: string }).enrolmentId)).size !== candidates.length ||
    typeof list.truncated !== 'boolean' ||
    !isCount(list.withheldUnprovenMembership)
  )
    throw ConsoleAPIError.invalidResponse()
  return list as unknown as MDMInactiveRetirementCandidates
}

function isMDMInactiveRetirementCandidate(value: unknown): value is MDMInactiveRetirementCandidate {
  const candidate = exactResponseRecord(value, ['enrolmentId', 'platform', 'lastSeenAt', 'inactiveDays'])
  return isCanonicalUUID(candidate.enrolmentId) && isNullableString(candidate.platform) && isUTCTimestamp(candidate.lastSeenAt) && isCount(candidate.inactiveDays)
}

function parseMDMInactiveRetirementResult(value: unknown, requested: readonly string[]): MDMInactiveRetirementResult {
  const result = responseRecord(value, ['schemaVersion', 'evaluatedAt', 'outcomes'], ['halted'])
  const outcomes = result.outcomes
  if (
    result.schemaVersion !== 1 ||
    !isUTCTimestamp(result.evaluatedAt) ||
    !Array.isArray(outcomes) ||
    outcomes.length !== requested.length ||
    !outcomes.every(isMDMInactiveRetirementOutcome) ||
    !outcomes.every((outcome) => requested.includes((outcome as { enrolmentId: string }).enrolmentId)) ||
    new Set(outcomes.map((outcome) => (outcome as { enrolmentId: string }).enrolmentId)).size !== outcomes.length ||
    ('halted' in result && (typeof result.halted !== 'string' || result.halted === ''))
  )
    throw ConsoleAPIError.invalidResponse()
  return result as unknown as MDMInactiveRetirementResult
}

function isMDMInactiveRetirementOutcome(value: unknown): value is MDMInactiveRetirementOutcome {
  const outcome = responseRecord(value, ['enrolmentId', 'outcome'], ['reason', 'receipt'])
  return (
    isCanonicalUUID(outcome.enrolmentId) &&
    (outcome.outcome === 'retired' || outcome.outcome === 'skipped' || outcome.outcome === 'not-attempted') &&
    (!('reason' in outcome) || (typeof outcome.reason === 'string' && outcome.reason !== '')) &&
    (outcome.outcome === 'retired' ? isMDMInactiveRetirementReceipt(outcome.receipt, outcome.enrolmentId) : !('receipt' in outcome))
  )
}

function isMDMInactiveRetirementReceipt(value: unknown, expectedEnrolmentId: string): boolean {
  const receipt = exactResponseRecord(value, [
    'retirementId',
    'retiredByOwnerUserId',
    'retiredAt',
    'targetEnrolmentId',
    'enrolmentIds',
    'publicState',
    'identityDisposition',
    'identityCount',
    'lineageCount',
    'parkedCommandCount',
  ])
  const ids = receipt.enrolmentIds
  return (
    isCanonicalUUID(receipt.retirementId) &&
    isCanonicalUUID(receipt.retiredByOwnerUserId) &&
    isUTCTimestamp(receipt.retiredAt) &&
    receipt.targetEnrolmentId === expectedEnrolmentId &&
    Array.isArray(ids) &&
    ids.length >= 1 &&
    ids.length <= 1024 &&
    ids.every((id, index) => isCanonicalUUID(id) && (index === 0 || (ids[index - 1] as string) < id)) &&
    ids.includes(expectedEnrolmentId) &&
    receipt.publicState === 'retired' &&
    receipt.identityDisposition === 'retired-enrolment-denied' &&
    isPositiveCount(receipt.identityCount) &&
    receipt.identityCount <= 4096 &&
    isPositiveCount(receipt.lineageCount) &&
    receipt.lineageCount <= 4096 &&
    isCount(receipt.parkedCommandCount)
  )
}

function parseMDMDeviceRead(value: unknown, expectedDeviceId: string): MDMDeviceRead {
  const record = exactResponseRecord(value, ['deviceId', 'agent', 'mdm'])
  if (record.deviceId !== expectedDeviceId || !isMDMDeviceAgentSource(record.agent) || !isMDMDeviceSource(record.mdm)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as MDMDeviceRead
}

function parseMDMDeviceIdentity(value: unknown, expectedDeviceId: string): MDMDeviceIdentity {
  const { deviceId, enrolmentId } = exactResponseRecord(value, ['deviceId', 'enrolmentId'])
  if (!isCanonicalUUID(deviceId) || deviceId !== expectedDeviceId || (enrolmentId !== null && !isCanonicalUUID(enrolmentId))) throw ConsoleAPIError.invalidResponse()
  return { deviceId, enrolmentId }
}

function isMDMDeviceAgentSource(value: unknown): boolean {
  if (value === null) return true
  try {
    const record = exactResponseRecord(value, ['observationId', 'collectedAt', 'acceptedAt', 'profiles', 'privacyGrants'])
    return isCanonicalUUID(record.observationId) && isTimestamp(record.collectedAt) && isTimestamp(record.acceptedAt) &&
      isMDMProfiles(record.profiles) && isMDMPrivacyGrants(record.privacyGrants)
  } catch {
    return false
  }
}

function isMDMProfiles(value: unknown): boolean {
  try {
    const record = exactResponseRecord(value, ['status', 'items'])
    return (record.status === 'observed' || record.status === 'unavailable') && Array.isArray(record.items) &&
      record.items.every(isMDMInstalledProfile) && (record.status === 'observed' || record.items.length === 0)
  } catch {
    return false
  }
}

function isMDMInstalledProfile(value: unknown): boolean {
  try {
    const record = exactResponseRecord(value, ['identifier', 'uuid', 'displayName', 'organization', 'installedAt', 'scope', 'source'])
    return typeof record.identifier === 'string' && record.identifier !== '' && isCanonicalUUID(record.uuid) &&
      isNullableString(record.displayName) && isNullableString(record.organization) && isNullableTimestamp(record.installedAt) &&
      (record.scope === 'device' || record.scope === 'user') &&
      (record.source === 'raw_upload' || record.source === 'enrolment' || record.source === 'other')
  } catch {
    return false
  }
}

function isMDMPrivacyGrants(value: unknown): boolean {
  try {
    const record = exactResponseRecord(value, ['status', 'fullDiskAccess', 'appManagement'])
    if (record.status === 'not-collected') return record.fullDiskAccess === null && record.appManagement === null
    return record.status === 'observed' && validPrivacyGrantState(record.fullDiskAccess) && validPrivacyGrantState(record.appManagement)
  } catch {
    return false
  }
}

function isMDMLockSupport(value: unknown): boolean {
  return value === 'supported' || value === 'unsupported' || value === 'not-applicable' || value === 'unknown'
}

function isMDMLockVerdict(value: unknown): boolean {
  try {
    const record = exactResponseRecord(value, ['support', 'reason'])
    return isMDMLockSupport(record.support) && isNullableString(record.reason)
  } catch {
    return false
  }
}

function isMDMLockReport(value: unknown): boolean {
  try {
    const record = exactResponseRecord(value, ['support', 'reason', 'enabled', 'observedAt'])
    return isMDMLockSupport(record.support) && isNullableString(record.reason) && isNullableBoolean(record.enabled) && isNullableTimestamp(record.observedAt)
  } catch {
    return false
  }
}

function isMDMActivationLockReport(value: unknown): boolean {
  try {
    const record = exactResponseRecord(value, ['support', 'reason', 'enabled', 'observedAt', 'bypassEscrow'])
    return isMDMLockSupport(record.support) && isNullableString(record.reason) && isNullableBoolean(record.enabled) && isNullableTimestamp(record.observedAt) && isMDMLockVerdict(record.bypassEscrow)
  } catch {
    return false
  }
}

function isMDMLockState(value: unknown): boolean {
  try {
    const record = exactResponseRecord(value, ['recoveryLock', 'activationLock', 'evidence'])
    const evidence = exactResponseRecord(record.evidence, ['platform', 'appleSilicon', 'supervised', 'enrolmentMode', 'ade'])
    return isMDMLockReport(record.recoveryLock) && isMDMActivationLockReport(record.activationLock) && isNullableString(evidence.platform) && isNullableBoolean(evidence.appleSilicon) && isNullableBoolean(evidence.supervised) && isNullableString(evidence.enrolmentMode) && typeof evidence.ade === 'boolean'
  } catch {
    return false
  }
}

function isMDMDeviceSource(value: unknown): boolean {
  try {
    const record = responseRecord(value, ['status', 'modelIdentifier', 'operatingSystem', 'osVersion', 'supportFlags', 'profiles', 'correlation', 'declarative', 'fileVault'], ['lockState', 'fileVaultRotation', 'setupAssistantRelease', 'correlationAuthor', 'suggestedDeviceChannelId', 'conflictingReport'])
    if (record.suggestedDeviceChannelId !== undefined && (!isMDMCorrelation(record.correlation) || record.correlation.status !== 'high' || typeof record.suggestedDeviceChannelId !== 'string' || !record.suggestedDeviceChannelId || record.suggestedDeviceChannelId.length > 255)) return false
    if (record.conflictingReport !== undefined && (record.status !== 'unavailable' || typeof record.conflictingReport !== 'boolean')) return false
    if (record.correlationAuthor !== undefined && (record.status !== 'observed' || !isCorrelationAuthor(record.correlationAuthor))) return false
    if (record.fileVaultRotation !== undefined && !isMDMFileVaultRotation(record.fileVaultRotation)) return false
    if (record.setupAssistantRelease !== undefined && !isMDMSetupAssistantRelease(record.setupAssistantRelease)) return false
    if (!isMDMEnrolmentSupportFlags(record.supportFlags)) return false
    if (record.lockState !== undefined && !isMDMLockState(record.lockState)) return false
    if (record.status === 'unavailable') return record.modelIdentifier === null && record.operatingSystem === null && record.osVersion === null && record.supportFlags.length === 0 && isMDMProviderProfiles(record.profiles) && record.profiles.status === 'unavailable' && record.correlation === null && isMDMDeclarative(record.declarative) && record.declarative.status === 'unavailable' && record.fileVault === null && record.lockState === undefined && record.fileVaultRotation === undefined && record.setupAssistantRelease === undefined
    return record.status === 'observed' && isNullableString(record.modelIdentifier) && isNullableString(record.operatingSystem) && isNullableString(record.osVersion) && isMDMProviderProfiles(record.profiles) && isMDMCorrelation(record.correlation) && isMDMDeclarative(record.declarative) && record.declarative.status === 'observed' && isMDMFileVaultVerdict(record.fileVault)
  } catch {
    return false
  }
}

function isMDMSetupAssistantRelease(value: unknown): value is MDMSetupAssistantRelease {
  try {
    const record = exactResponseRecord(value, ['enrolmentId', 'ade', 'awaitingConfiguration', 'observedAt', 'available', 'reason'])
    if (!isCanonicalUUID(record.enrolmentId) || typeof record.ade !== 'boolean' || !isNullableBoolean(record.awaitingConfiguration) ||
      !isNullableTimestamp(record.observedAt) || (record.awaitingConfiguration === null) !== (record.observedAt === null) || typeof record.available !== 'boolean') return false
    return record.available
      ? record.reason === null && record.ade && record.awaitingConfiguration === true
      : typeof record.reason === 'string' && record.reason.length > 0
  } catch { return false }
}

function isMDMFileVaultRotation(value: unknown): value is MDMFileVaultRotation {
  try {
    const record = exactResponseRecord(value, ['deviceChannelId', 'available', 'reason', 'state'])
    const open = ['queued', 'in_flight', 'awaiting_confirmation', 'unknown_outcome'].includes(String(record.state))
    return typeof record.deviceChannelId === 'string' && record.deviceChannelId.length > 0 && record.deviceChannelId.length <= 255 &&
      typeof record.available === 'boolean' && (record.available ? record.reason === null && !open : typeof record.reason === 'string' && record.reason.length > 0) &&
      (record.state === null || open || record.state === 'completed' || record.state === 'failed')
  } catch { return false }
}

function parseFileVaultRotationReceipt(value: unknown, deviceChannelId: string): MDMFileVaultRotationReceipt {
  const record = exactResponseRecord(value, ['rotationId', 'deviceChannelId', 'enrolmentId', 'commandUuid', 'fromGeneration', 'state', 'requestedAt', 'expiresAt'])
  if (!isCanonicalUUID(record.rotationId) || record.deviceChannelId !== deviceChannelId || !isCanonicalUUID(record.enrolmentId) || !isCanonicalUUID(record.commandUuid) || !Number.isSafeInteger(record.fromGeneration) || Number(record.fromGeneration) < 1 || record.state !== 'queued' || !isTimestamp(record.requestedAt) || !isTimestamp(record.expiresAt)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as MDMFileVaultRotationReceipt
}

function isMDMFileVaultVerdict(value: unknown): value is MDMFileVaultVerdict {
  try {
    const optional = value !== null && typeof value==='object' && !Array.isArray(value) && Object.hasOwn(value,'lastRejectionReason')
    const record = exactResponseRecord(value, ['state','recoverable','anomalyOpen','revealedSinceRotation','rotationIntervalMonths','nextRotationDueAt','rotationOverdue',...(optional?['lastRejectionReason']:[])])
    const interval = record.rotationIntervalMonths
    const scheduled = interval !== null && Number.isSafeInteger(interval) && Number(interval) >= 1
    return typeof record.state==='string' && typeof record.recoverable==='boolean' && typeof record.anomalyOpen==='boolean' && typeof record.revealedSinceRotation==='boolean' && (record.lastRejectionReason===undefined || typeof record.lastRejectionReason==='string') &&
      (interval === null || scheduled) && typeof record.rotationOverdue==='boolean' &&
      (record.nextRotationDueAt === null ? !record.rotationOverdue : scheduled && isTimestamp(record.nextRotationDueAt))
  } catch {return false}
}

function isMDMDeclarative(value: unknown): value is MDMDeclarative {
  try {
    const record = exactResponseRecord(value, ['status', 'channels'])
    if (!Array.isArray(record.channels) || !record.channels.every(isMDMDeclarativeChannel)) return false
    return (record.status === 'observed' || record.status === 'unavailable') &&
      (record.status === 'observed' || record.channels.length === 0)
  } catch {
    return false
  }
}

function isMDMDeclarativeChannel(value: unknown): value is MDMDeclarativeChannel {
  try {
    const record = responseRecord(value, ['enrolmentId', 'channel', 'enabled', 'enabledAt', 'enabledBy', 'enabledByDisplayName', 'supervisionKnown', 'supervised', 'preSyncRefusal', 'capabilities', 'manifestWithheld', 'manifestRecomputeFailedAt', 'assignedCount', 'lastReportAt', 'lastFullReportAt', 'drift', 'declarations', 'receipts', 'statusFacts', 'inventoryFacts', 'deviceFacts', 'agentPackages'], ['maintenanceRetries', 'manifestEvaluationKind', 'agentPackagesTruncated', 'statusEntriesDropped'])
    if (!isCanonicalUUID(record.enrolmentId) || (record.channel !== 'device' && record.channel !== 'user') || typeof record.enabled !== 'boolean' ||
        !isNullableTimestamp(record.enabledAt) || !isNullableString(record.enabledBy) || !isNullableString(record.enabledByDisplayName) || typeof record.supervisionKnown !== 'boolean' ||
        !isNullableBoolean(record.supervised) || !isMDMPreSyncRefusal(record.preSyncRefusal) ||
        (record.capabilities !== 'advertised' && record.capabilities !== 'not-reported' && record.capabilities !== 'unreadable') ||
        typeof record.manifestWithheld !== 'boolean' || !isNullableTimestamp(record.manifestRecomputeFailedAt) || !isCount(record.assignedCount) ||
        (record.maintenanceRetries !== undefined && (!Array.isArray(record.maintenanceRetries) ||
          record.maintenanceRetries.length === 0 || new Set(record.maintenanceRetries).size !== record.maintenanceRetries.length ||
          !record.maintenanceRetries.every(job => maintenanceJobs.includes(job)))) ||
        (record.manifestEvaluationKind !== undefined && (record.manifestRecomputeFailedAt === null ||
          (record.manifestEvaluationKind !== 'stale-answer' && record.manifestEvaluationKind !== 'evaluation-failed'))) ||
        (record.agentPackagesTruncated !== undefined && record.agentPackagesTruncated !== true) ||
        (record.statusEntriesDropped !== undefined && !isPositiveCount(record.statusEntriesDropped)) ||
        !isNullableTimestamp(record.lastReportAt) || !isNullableTimestamp(record.lastFullReportAt) ||
        (record.drift !== 'converged' && record.drift !== 'drifting' && record.drift !== 'unreported') ||
        !Array.isArray(record.declarations) || !record.declarations.every(isMDMDeclarationState) ||
        !Array.isArray(record.receipts) || !record.receipts.every(isMDMDeclarativeReceipt) ||
        !Array.isArray(record.statusFacts) || !record.statusFacts.every(isMDMDeclarativeFact) ||
        !Array.isArray(record.inventoryFacts) || !record.inventoryFacts.every(isMDMDeclarativeFact) || !isMDMTypedDeviceFacts(record.deviceFacts) || !Array.isArray(record.agentPackages) || !record.agentPackages.every(isAgentPackageStatus)) return false
    // 'unexpected' is the one state of a declaration the manifest does not list.
    return record.manifestWithheld === (record.capabilities !== 'advertised' && record.assignedCount > 0 && record.declarations.every((declaration) => declaration.state === 'unexpected'))
  } catch {
    return false
  }
}

// Independently retained closed v2 and v3 projections from Apple device-management revision
// 09f249a06e7e3289930bf6d05f38fb562f748ebf, declarative/status/*.yaml.
const typedAppStates = ['optional', 'queued', 'not-present', 'prompting-for-consent', 'prompting-for-login', 'prompting-for-management', 'downloading', 'installing', 'managed', 'managed-but-uninstalled', 'failed']
const typedAppUpdates = ['available', 'prompting-for-update', 'prompting-for-update-login', 'updating', 'failed']
const typedPackageStates = ['optional', 'queued', 'prompting-for-consent', 'downloading', 'installing', 'installed', 'failed']
type TypedDefinition = { readonly name: string; readonly kind: MDMTypedItem['kind']; readonly enums?: readonly string[]; readonly fields?: Readonly<Record<string, 'string' | 'boolean' | 'integer' | 'app-state' | 'app-update' | 'package-state'>>; readonly required?: readonly string[] }
const typedAccountExtras: Readonly<Record<string, readonly string[]>> = {
  caldav: ['hostname', 'port', 'are-calendars-enabled', 'are-reminders-enabled'], carddav: ['hostname', 'port'],
  exchange: ['hostname', 'port', 'is-mail-enabled', 'are-calendars-enabled', 'are-contacts-enabled', 'are-notes-enabled', 'are-reminders-enabled'],
  google: ['is-mail-enabled', 'are-calendars-enabled', 'are-contacts-enabled', 'are-notes-enabled'], ldap: ['hostname', 'port', 'is-enabled'],
  'mail.incoming': ['hostname', 'port', 'is-mail-enabled', 'are-notes-enabled'], 'mail.outgoing': ['hostname', 'port'], 'subscribed-calendar': ['calendar-url', 'is-enabled'],
}
const typedDefinitionsV2: readonly TypedDefinition[] = [
  ...['device.operating-system.version', 'device.operating-system.build-version', 'device.operating-system.supplemental.build-version', 'device.operating-system.supplemental.extra-version'].map((name): TypedDefinition => ({ name, kind: 'string' })),
  { name: 'device.power.battery-health', kind: 'string', enums: ['non-genuine', 'normal', 'service-recommended', 'unknown', 'unsupported'] },
  ...Object.entries(typedAccountExtras).map(([suffix, extras]): TypedDefinition => ({name: `account.list.${suffix}`, kind: 'accounts', required: ['identifier'], fields: Object.fromEntries(['identifier', 'declaration-identifier', 'visible-name', 'username', ...extras].map((field) => [field, field === 'port' ? 'integer' : field.startsWith('is-') || field.startsWith('are-') ? 'boolean' : 'string']))})),
  { name: 'security.certificate.list', kind: 'certificates', required: ['identifier', 'subject-summary', 'is-identity'], fields: { identifier: 'string', 'declaration-identifier': 'string', 'subject-summary': 'string', 'is-identity': 'boolean' } },
  { name: 'app.managed.list', kind: 'apps', required: ['identifier'], fields: { identifier: 'string', 'declaration-identifier': 'string', name: 'string', 'external-version-id': 'integer', version: 'string', 'short-version': 'string', state: 'app-state', 'update-state': 'app-update' } },
  { name: 'package.list', kind: 'packages', required: ['identifier'], fields: { identifier: 'string', 'declaration-identifier': 'string', name: 'string', version: 'string', state: 'package-state' } },
  { name: 'security.lockdown-mode', kind: 'boolean' }, { name: 'diskmanagement.filevault.enabled', kind: 'boolean' },
  { name: 'mdm.enrollment-type', kind: 'string', enums: ['none', 'supervised', 'device', 'user'] }, { name: 'mdm.is-awaiting-configuration', kind: 'boolean' },
  { name: 'softwareupdate.device-id', kind: 'string' },
  { name: 'softwareupdate.install-state', kind: 'string', enums: ['none', 'downloading', 'prepared', 'installing', 'failed'] },
  { name: 'softwareupdate.install-reason', kind: 'software-update-install-reason' },
  { name: 'softwareupdate.pending-version', kind: 'software-update-pending-version' },
  { name: 'softwareupdate.failure-reason', kind: 'software-update-failure-reason' },
]
const typedDefinitionsV3: readonly TypedDefinition[] = [...typedDefinitionsV2, { name: 'services.background-task', kind: 'background-tasks' }]
const typedDefinitionsV4: readonly TypedDefinition[] = [...typedDefinitionsV3, { name: 'passcode.is-compliant', kind: 'boolean' }, { name: 'passcode.is-present', kind: 'boolean' }]
// V5: the scalar iOS device metadata of the generated iOS subscription (BMC-0439).
const typedDefinitionsV5: readonly TypedDefinition[] = [
  ...typedDefinitionsV4,
  ...['device.identifier.serial-number', 'device.identifier.udid', 'device.model.family', 'device.model.identifier', 'device.model.marketing-name', 'device.model.number', 'device.operating-system.family', 'device.operating-system.marketing-name'].map((name): TypedDefinition => ({ name, kind: 'string' })),
  { name: 'enhanced-logging.status', kind: 'string', enums: ['none', 'waiting-for-consent', 'collecting', 'follow-up-question', 'upload-consent', 'uploading', 'finished', 'failed', 'cancelled', 'declined'] },
  { name: 'enhanced-logging.timestamp', kind: 'string' },
  { name: 'mdm.is-return-to-service', kind: 'boolean' },
  { name: 'mdm.is-shared-ipad', kind: 'boolean' },
]
// V6 is presentation only and never stored: the macOS view of a current document,
// V5 without the items Apple does not offer on macOS (BMC-0449).
const typedIOSOnlyItems: readonly string[] = ['passcode.is-compliant', 'passcode.is-present', 'mdm.is-return-to-service', 'mdm.is-shared-ipad']
const typedDefinitionsV6: readonly TypedDefinition[] = typedDefinitionsV5.filter((definition) => !typedIOSOnlyItems.includes(definition.name))

function isSoftwareUpdateDictionary(value: unknown, kind: MDMTypedItem['kind']): boolean {
  try {
    if (new TextEncoder().encode(JSON.stringify(value)).byteLength > 32 * 1024) return false
    if (kind === 'software-update-install-reason') {
      const record = responseRecord(value, ['reason'], ['declaration-id'])
      const reasons = ['system-settings', 'install-tonight', 'auto-update', 'notification', 'setup-assistant', 'command-line', 'mdm', 'declaration']
      return Array.isArray(record.reason) && record.reason.every((reason) => typeof reason === 'string' && reasons.includes(reason)) &&
        (!('declaration-id' in record) || typeof record['declaration-id'] === 'string' && record.reason.includes('declaration'))
    }
    if (kind === 'software-update-pending-version') {
      const record = responseRecord(value, ['os-version', 'build-version'], ['target-local-date-time'])
      return typeof record['os-version'] === 'string' && typeof record['build-version'] === 'string' &&
        (!('target-local-date-time' in record) || isSoftwareUpdateLocalTime(record['target-local-date-time']))
    }
    if (kind === 'software-update-failure-reason') {
      const record = responseRecord(value, ['count'], ['reason', 'timestamp'])
      return typeof record.count === 'number' && Number.isSafeInteger(record.count) && record.count >= 0 &&
        (!('reason' in record) || record.count > 0 && typeof record.reason === 'string') &&
        (!('timestamp' in record) || record.count > 0 && isSoftwareUpdateTimestamp(record.timestamp))
    }
    return false
  } catch { return false }
}
function isSoftwareUpdateLocalTime(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(value)) return false
  const date = new Date(value + 'Z')
  return !Number.isNaN(date.valueOf()) && date.toISOString().slice(0, 19) === value
}
function isSoftwareUpdateTimestamp(value: unknown): value is string {
  if (typeof value !== 'string') return false
  // Match the frozen server's time.Parse(RFC3339Nano), including its Go
  // general-parser fallback: one/two-digit hours, comma/period fractions of
  // arbitrary precision, and inclusive offset hour 24/minute 60. The caller
  // already enforces the dictionary byte budget. Only fixed-width numeric
  // components are converted; fraction digits are checked, never exponentiated.
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{1,2}):(\d{2}):(\d{2})(?:[.,]\d+)?(Z|[+-](\d{2}):(\d{2}))$/.exec(value)
  if (match === null) return false
  const year = Number(match[1]), month = Number(match[2]), day = Number(match[3])
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)
  const monthDays = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  return month >= 1 && month <= 12 && day >= 1 && day <= monthDays[month - 1]! &&
    Number(match[4]) <= 23 && Number(match[5]) <= 59 && Number(match[6]) <= 59 &&
    (match[7] === 'Z' || Number(match[8]) <= 24 && Number(match[9]) <= 60)
}
function isDDMEnrolmentFacts(value: unknown): boolean {
  try { const record = exactResponseRecord(value, ['enrolmentId', 'deviceFacts']); return isCanonicalUUID(record.enrolmentId) && isMDMTypedDeviceFacts(record.deviceFacts) } catch { return false }
}
function isMDMTypedDeviceFacts(value: unknown): value is MDMTypedDeviceFacts {
  try {
    const doc = exactResponseRecord(value, ['schemaVersion', 'items'])
    const typedDefinitions = doc.schemaVersion === 2 ? typedDefinitionsV2 : doc.schemaVersion === 3 ? typedDefinitionsV3 : doc.schemaVersion === 4 ? typedDefinitionsV4 : doc.schemaVersion === 5 ? typedDefinitionsV5 : doc.schemaVersion === 6 ? typedDefinitionsV6 : undefined
    if (typedDefinitions === undefined || new TextEncoder().encode(JSON.stringify(doc)).byteLength > 1024 * 1024 || !Array.isArray(doc.items) || doc.items.length !== typedDefinitions.length) return false
    const names = new Set<string>()
    return doc.items.every((value) => {
      const item = exactResponseRecord(value, ['statusItem', 'kind', 'state', 'observedAt', 'reportId', 'value'])
      const definition = typedDefinitions.find((definition) => definition.name === item.statusItem)
      if (definition === undefined || names.has(definition.name) || item.kind !== definition.kind || typeof item.state !== 'string' || !['reported', 'partial', 'unreported', 'invalid'].includes(item.state)) return false
      names.add(definition.name)
      if (item.state === 'unreported') return item.observedAt === null && item.reportId === null && item.value === null
      if (!isTimestamp(item.observedAt) || !isCanonicalUUID(item.reportId)) return false
      if (definition.kind.startsWith('software-update-')) {
        if (item.state === 'partial') return false
        return item.state === 'invalid' ? item.value === null : isSoftwareUpdateDictionary(item.value, definition.kind)
      }
      if (definition.kind === 'background-tasks') return isBackgroundRegistrations(item.value)
      if (definition.fields !== undefined) {
        if (!Array.isArray(item.value) || item.value.length > 4096) return false
        const identifiers = new Set<string>()
        return item.value.every((entry) => {
          if (!isMDMTypedRecord(entry, definition) || identifiers.has(entry.identifier)) return false
          identifiers.add(entry.identifier)
          return true
        })
      }
      if (item.state === 'partial') return false
      if (item.state === 'invalid') return item.value === null
      return definition.kind === 'boolean' ? typeof item.value === 'boolean' : typeof item.value === 'string' && (definition.enums === undefined || definition.enums.includes(item.value))
    })
  } catch { return false }
}
function isMDMTypedRecord(value: unknown, definition: TypedDefinition): value is MDMTypedRecord {
  try {
    const fields = definition.fields ?? {}
    const required = ['observedAt', 'reportId', ...(definition.required ?? [])]
    const record = responseRecord(value, required, Object.keys(fields).filter((key) => !required.includes(key)))
    if (typeof record.identifier !== 'string' || record.identifier === '' || !isTimestamp(record.observedAt) || !isCanonicalUUID(record.reportId)) return false
    return Object.entries(fields).every(([key, kind]) => {
      if (!(key in record)) return true
      const value = record[key]
      if (kind === 'boolean') return typeof value === 'boolean'
      if (kind === 'integer') return typeof value === 'number' && Number.isSafeInteger(value)
      if (typeof value !== 'string') return false
      if (kind === 'app-state') return typedAppStates.includes(value)
      if (kind === 'app-update') return typedAppUpdates.includes(value)
      if (kind === 'package-state') return typedPackageStates.includes(value)
      return true
    })
  } catch { return false }
}

function isBackgroundRegistrations(value: unknown): value is readonly BackgroundTaskRegistration[] {
 try {
  if (!Array.isArray(value) || value.length > 4096) return false
  let previous: Uint8Array | null = null
  return value.every((item) => {
   const record = responseRecord(item, ['identifier','uid','path','state','type','observedAt','reportId'], ['code-signature','launchd'])
   if (typeof record.identifier !== 'string' || record.identifier === '' || typeof record.uid !== 'number' || !Number.isSafeInteger(record.uid) || typeof record.path !== 'string' || !['not-registered','enabled','requires-approval','not-found'].includes(String(record.state)) || typeof record.state !== 'string' || !['daemon','agent','login-item','app','user-item'].includes(String(record.type)) || typeof record.type !== 'string' || !isTimestamp(record.observedAt) || !isCanonicalUUID(record.reportId) || new TextEncoder().encode(JSON.stringify(record)).byteLength > 32 * 1024 || ('code-signature' in record && typeof record['code-signature'] !== 'string')) return false
   // Match Go sort.Strings' UTF-8 byte order, not JavaScript UTF-16 order.
   const identifier = new TextEncoder().encode(record.identifier)
   if (previous !== null) {
    const shared = Math.min(identifier.length, previous.length)
    let index = 0
    while (index < shared && identifier[index] === previous[index]) index++
    if (index === shared ? identifier.length <= previous.length : identifier[index]! <= previous[index]!) return false
   }
   previous = identifier
   if ('launchd' in record) {
    if (record.type !== 'daemon' && record.type !== 'agent') return false
    const launchd = responseRecord(record.launchd, ['label','program','checksum'], ['device-management'])
    if (![launchd.label,launchd.program,launchd.checksum].every((value) => typeof value === 'string')) return false
    if ('device-management' in launchd) {
     const attribution = exactResponseRecord(launchd['device-management'], ['configuration-identifier','asset-identifier'])
     if (!Object.values(attribution).every((value) => typeof value === 'string')) return false
    }
   }
   return true
  })
 } catch { return false }
}

function isFirewallSettings(value: unknown): value is FirewallSettings {
 try {
  const settings = responseRecord(value, [], ['FirewallEnabled','BlockAllIncoming','StealthMode','Applications','LoggingEnabled','LoggingOption'])
  if (new TextEncoder().encode(JSON.stringify(settings)).byteLength > 128 * 1024) return false
  for (const key of ['FirewallEnabled','BlockAllIncoming','StealthMode','LoggingEnabled']) if (key in settings && typeof settings[key] !== 'boolean') return false
  if ('LoggingOption' in settings && (typeof settings.LoggingOption !== 'string' || !['throttled','brief','detail'].includes(settings.LoggingOption))) return false
  if ('Applications' in settings) {
   if (!Array.isArray(settings.Applications) || settings.Applications.length > 256) return false
   for (const value of settings.Applications) {
    const app = responseRecord(value, [], ['Allowed','BundleID','Name'])
    if ('Allowed' in app && typeof app.Allowed !== 'boolean') return false
    for (const key of ['BundleID','Name']) if (key in app && (typeof app[key] !== 'string' || new TextEncoder().encode(app[key]).byteLength > 4096)) return false
   }
  }
  return true
 } catch { return false }
}

function parseMDMSecurityBaselineRead(value: unknown, expectedDeviceId: string): MDMSecurityBaselineRead {
 try {
  const record = exactResponseRecord(value, ['deviceId','status','channels'])
  if (record.deviceId !== expectedDeviceId || !isCanonicalUUID(record.deviceId) || (record.status !== 'observed' && record.status !== 'unavailable') || !Array.isArray(record.channels) || new TextEncoder().encode(JSON.stringify(record)).byteLength > 1024 * 1024 || (record.status === 'unavailable' && record.channels.length !== 0)) throw ConsoleAPIError.invalidResponse()
  const channels = new Set<string>()
  for (const value of record.channels) {
   const channel = exactResponseRecord(value, ['enrolmentId','channel','baseline'])
   if (!isCanonicalUUID(channel.enrolmentId) || channels.has(channel.enrolmentId) || (channel.channel !== 'device' && channel.channel !== 'user')) throw ConsoleAPIError.invalidResponse()
   channels.add(channel.enrolmentId)
   const baseline = exactResponseRecord(channel.baseline, ['schemaVersion','controls'])
   if (baseline.schemaVersion !== 1 || !Array.isArray(baseline.controls) || baseline.controls.length !== 8) throw ConsoleAPIError.invalidResponse()
   const names = new Set<string>()
   for (const value of baseline.controls) {
    const control = exactResponseRecord(value, ['control','source','availability','reason','provenance','value'])
    if (typeof control.control !== 'string' || !['passcode','disk-management','background-tasks','firewall','gatekeeper','system-extension','managed-login-item','notifications'].includes(control.control) || names.has(control.control)) throw ConsoleAPIError.invalidResponse()
    names.add(control.control)
    const registration = control.control === 'background-tasks' || control.control === 'managed-login-item'
    const firewall = control.control === 'firewall'
    if (!registration && !firewall) {
     if (control.source !== 'none' || control.availability !== 'unavailable' || control.reason !== 'unsupported-apple-resulting-state' || control.provenance !== null || control.value !== null) throw ConsoleAPIError.invalidResponse()
     continue
    }
    if (control.source !== (firewall ? 'inventory' : 'ddm')) throw ConsoleAPIError.invalidResponse()
    if (control.availability === 'unreported') {
     if (control.reason !== 'no-resulting-observation' || control.provenance !== null || control.value !== null) throw ConsoleAPIError.invalidResponse()
     continue
    }
    const reason = control.availability === 'reported' ? null : control.availability === 'invalid' ? 'invalid-resulting-observation' : registration && control.availability === 'partial' ? 'incomplete-registration-observation' : undefined
    if (reason === undefined || control.reason !== reason) throw ConsoleAPIError.invalidResponse()
    const provenance = exactResponseRecord(control.provenance, ['path','observedAt','reportId'])
    if (!isTimestamp(provenance.observedAt) || provenance.path !== (firewall ? 'SecurityInfo/SecurityInfo/FirewallSettings' : 'services.background-task') || (firewall ? provenance.reportId !== null : !isCanonicalUUID(provenance.reportId))) throw ConsoleAPIError.invalidResponse()
    if (firewall && control.availability === 'invalid') { if (control.value !== null) throw ConsoleAPIError.invalidResponse(); continue }
    const observation = exactResponseRecord(control.value, [firewall ? 'firewall' : 'registrations'])
    if (firewall ? !isFirewallSettings(observation.firewall) : !isBackgroundRegistrations(observation.registrations)) throw ConsoleAPIError.invalidResponse()
    if (control.control === 'managed-login-item' && (observation.registrations as readonly BackgroundTaskRegistration[]).some((task) => task.type !== 'login-item')) throw ConsoleAPIError.invalidResponse()
   }
  }
  return record as unknown as MDMSecurityBaselineRead
 } catch { throw ConsoleAPIError.invalidResponse() }
}

function isMDMPreSyncRefusal(value: unknown): value is MDMPreSyncRefusal {
  try {
    const record = exactResponseRecord(value, ['refused', 'reason'])
    return typeof record.refused === 'boolean' && isNullableString(record.reason) && (record.refused || record.reason === null)
  } catch {
    return false
  }
}

function isMDMDeclarativeReceipt(value: unknown): value is MDMDeclarativeReceipt {
  try {
    const record = exactResponseRecord(value, ['commandUuid', 'queueId', 'requestedAt', 'queueStage', 'resultStage', 'receivedAt', 'failureStage'])
    return isCanonicalUUID(record.commandUuid) && isCanonicalUUID(record.queueId) && isTimestamp(record.requestedAt) &&
      typeof record.queueStage === 'string' && record.queueStage !== '' &&
      isNullableString(record.resultStage) && isNullableTimestamp(record.receivedAt) && isNullableString(record.failureStage)
  } catch {
    return false
  }
}

function isMDMDeclarativeFact(value: unknown): value is MDMDeclarativeFact {
  try {
    const record = exactResponseRecord(value, ['path', 'value', 'source', 'observedAt'])
    return typeof record.path === 'string' && record.path !== '' && typeof record.source === 'string' && record.source !== '' && isTimestamp(record.observedAt)
  } catch {
    return false
  }
}

function isMDMDeclarationState(value: unknown): value is MDMDeclarationState {
  try {
    const record = exactResponseRecord(value, ['identifier', 'class', 'state', 'active', 'valid', 'reasonCodes'])
    if (typeof record.identifier !== 'string' || record.identifier === '' ||
        (record.class !== 'activation' && record.class !== 'configuration' && record.class !== 'asset' && record.class !== 'management') ||
        (record.state !== 'unexpected' && record.state !== 'pending' && record.state !== 'stale-token' && record.state !== 'invalid' && record.state !== 'inactive' && record.state !== 'matched') ||
        !isNullableBoolean(record.active) || !isNullableString(record.valid) || !Array.isArray(record.reasonCodes) ||
        record.reasonCodes.length > 8 || !record.reasonCodes.every(isBoundedReasonCode)) return false
    if (record.state === 'pending') return record.active === null && record.valid === null
    return record.active !== null && record.valid !== null
  } catch {
    return false
  }
}

function isBoundedReasonCode(value: unknown): value is string {
  return typeof value === 'string' && new TextEncoder().encode(value).byteLength <= 128
}

function isMDMProviderProfiles(value: unknown): value is MDMProviderProfiles {
	try {
		const record = exactResponseRecord(value, ['status', 'items'])
		return (record.status === 'observed' || record.status === 'unavailable') && Array.isArray(record.items) &&
			record.items.every(isMDMProviderProfile) && (record.status === 'observed' || record.items.length === 0)
	} catch {
		return false
	}
}

function isMDMProviderProfile(value: unknown): value is MDMProviderProfile {
	try {
		const record = exactResponseRecord(value, ['identifier', 'uuid', 'displayName', 'organization', 'managed', 'source'])
		return typeof record.identifier === 'string' && record.identifier !== '' && isCanonicalUUID(record.uuid) &&
			isNullableString(record.displayName) && isNullableString(record.organization) && typeof record.managed === 'boolean' &&
			(record.source === 'raw_upload' || record.source === 'enrolment' || record.source === 'other')
	} catch {
		return false
	}
}

function parseMDMUncorrelatedEnrolments(value: unknown): readonly MDMUncorrelatedEnrolment[] {
	const record = exactResponseRecord(value, ['enrolments'])
	if (!Array.isArray(record.enrolments) || !record.enrolments.every(isMDMUncorrelatedEnrolment)) throw ConsoleAPIError.invalidResponse()
	return record.enrolments as readonly MDMUncorrelatedEnrolment[]
}

function isMDMUncorrelatedEnrolment(value: unknown): boolean {
	try {
		const record = exactResponseRecord(value, ['modelIdentifier', 'operatingSystem', 'osVersion', 'supportFlags', 'correlation'])
		return isNullableString(record.modelIdentifier) && isNullableString(record.operatingSystem) && isNullableString(record.osVersion) &&
			isMDMEnrolmentSupportFlags(record.supportFlags) &&
			isMDMCorrelation(record.correlation) &&
			(record.correlation.status === 'uncorrelated' || record.correlation.status === 'conflict') && record.correlation.confidence === 'none'
	} catch {
		return false
	}
}

function isMDMEnrolmentSupportFlags(value: unknown): value is readonly MDMEnrolmentSupportFlag[] {
  return Array.isArray(value) && value.every((item) => {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) return false
    const record = item as Record<string, unknown>
    const keys = Object.keys(record).sort()
    return keys.length === 2 && keys[0] === 'code' && keys[1] === 'minimumOSVersion' &&
      record.code === 'unsupported_os_floor' && record.minimumOSVersion === '27.0'
  })
}

function parseMDMLinkSuggestions(value: unknown): MDMLinkSuggestionPage {
  const { items, nextCursor } = responseRecord(value, ['items'], ['nextCursor'])
  if (nextCursor !== undefined && (typeof nextCursor !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(nextCursor))) throw ConsoleAPIError.invalidResponse()
  if (!Array.isArray(items)) throw ConsoleAPIError.invalidResponse()
  const fields = ['serialNumber', 'modelIdentifier', 'osVersion', 'lastContactAt', 'enrolledAt']
  function record(input: unknown, agent: boolean) {
    const row = exactResponseRecord(input, agent ? [...fields, 'deviceId', 'name', 'lastReportAt'] : fields)
    if (agent && !isTimestamp(row.lastReportAt)) throw ConsoleAPIError.invalidResponse()
    if (![row.serialNumber, row.modelIdentifier, row.osVersion].every(text => typeof text === 'string' && text.trim()) ||
        !isTimestamp(row.enrolledAt) || (row.lastContactAt !== null && !isTimestamp(row.lastContactAt))) throw ConsoleAPIError.invalidResponse()
    return row
  }
  const channels = new Set<string>()
  const enrolments = new Set<string>()
  const ids = new Set<string>()
  for (const item of items) {
    const row = exactResponseRecord(item, ['enrolmentId', 'deviceChannelId', 'status', 'enrolment', 'agents'])
    if (!isCanonicalUUID(row.enrolmentId) || enrolments.has(row.enrolmentId)) throw ConsoleAPIError.invalidResponse()
    enrolments.add(row.enrolmentId)
    const channel = row.deviceChannelId
    if (typeof channel !== 'string' || !channel || channel === '.' || channel === '..' || channels.has(channel) ||
        (row.status !== 'high' && row.status !== 'conflict') || !Array.isArray(row.agents) ||
        !row.agents.length || (row.status === 'high' && row.agents.length !== 1)) throw ConsoleAPIError.invalidResponse()
    channels.add(channel)
    record(row.enrolment, false)
    for (const candidate of row.agents) {
      const agent = record(candidate, true)
      if (!isCanonicalUUID(agent.deviceId) || ids.has(agent.deviceId) || typeof agent.name !== 'string' || !agent.name) throw ConsoleAPIError.invalidResponse()
      ids.add(agent.deviceId)
    }
  }
  return nextCursor === undefined ? { items } : { items, nextCursor }
}

function isMDMCorrelation(value: unknown): value is MDMCorrelation {
  try {
    const record = exactResponseRecord(value, ['status', 'confidence', 'evidence', 'evaluatedAt'])
    if (!isTimestamp(record.evaluatedAt) || !isMDMEvidence(record.evidence)) return false
    return (record.status === 'verified' && record.confidence === 'verified') ||
      (record.status === 'high' && record.confidence === 'high') ||
      ((record.status === 'uncorrelated' || record.status === 'conflict') && record.confidence === 'none')
  } catch {
    return false
  }
}

function isMDMEvidence(value: unknown): boolean {
  try {
    const record = exactResponseRecord(value, ['basis', 'tuple'])
    return (record.basis === 'complete-current-tuple' && record.tuple === 'complete') ||
      (record.basis === 'conflicting-current-tuples' && record.tuple === 'conflict') ||
      (record.basis === 'current-correlation-evaluation' && record.tuple === 'unavailable')
  } catch {
    return false
  }
}

function validDeviceDaemonPrivacyGrants(value: unknown): boolean {
  if (value === undefined) return true
  try {
    const grants = exactResponseRecord(value, ['fullDiskAccess', 'appManagement'])
    return validPrivacyGrantState(grants.fullDiskAccess) && validPrivacyGrantState(grants.appManagement)
  } catch {
    return false
  }
}

function validPrivacyGrantState(value: unknown): boolean {
  return value === 'granted' || value === 'denied' || value === 'undetermined'
}

function validDeviceConfigurationProfiles(value: unknown): boolean {
  if (value === undefined) return true
  if (!Array.isArray(value)) return false
  return value.every((profile) => {
    try {
      const record = exactResponseRecord(profile, ['identifier', 'uuid', 'displayName', 'organization', 'installedAt', 'scope'])
      return typeof record.identifier === 'string' && record.identifier !== '' && isCanonicalUUID(record.uuid) &&
        isNullableString(record.displayName) && isNullableString(record.organization) && isNullableTimestamp(record.installedAt) &&
        (record.scope === 'device' || record.scope === 'user')
    } catch {
      return false
    }
  })
}

function parseDeviceList(value: unknown): DeviceList {
  const record = responseRecord(value, ['items', 'nextCursor', 'livenessEvaluation'], ['checkInWindow', 'readOnlyFields'])
  const fields = record.readOnlyFields
  if (fields !== undefined && (!Array.isArray(fields) || new Set(fields).size !== fields.length || !fields.every((field) => field === 'tags' || field === 'updateRing'))) throw ConsoleAPIError.invalidResponse()
  if (!Array.isArray(record.items) || !isNullableString(record.nextCursor)) throw ConsoleAPIError.invalidResponse()
  const items = record.items.map((item) => parseDeviceSummary(item, false))
  const livenessEvaluation = parseLivenessEvaluation(record.livenessEvaluation)
  const page = { items, nextCursor: record.nextCursor, livenessEvaluation, ...(fields === undefined ? {} : { readOnlyFields: fields }) }
  if (record.checkInWindow === undefined) {
    if (items.some((item) => item.checkInHours !== undefined)) throw ConsoleAPIError.invalidResponse()
    return page
  }
  const window = responseRecord(record.checkInWindow, ['startsAt'], ['policyPublications'])
  const hour = 3_600_000
  const end = Date.parse(livenessEvaluation.evaluatedAt)
  const start = (Math.floor(end / hour) - fleetCheckInHours + 1) * hour
  const inWindow = (at: unknown): at is string => isUTCTimestamp(at) && Date.parse(at) >= start && Date.parse(at) <= end
  if (!isUTCTimestamp(window.startsAt) || Date.parse(window.startsAt) !== start) throw ConsoleAPIError.invalidResponse()
  const publications = window.policyPublications
  if (publications !== undefined && (!Array.isArray(publications) || publications.length > fleetCheckInHours || !publications.every(inWindow))) throw ConsoleAPIError.invalidResponse()
  if (items.some((item) =>
    item.postureChanges?.some((change) => !inWindow(change.changedAt)) ||
    (item.disk !== undefined && !inWindow(item.disk.collectedAt)) ||
    (item.scopedPolicyPublications !== undefined &&
      (publications === undefined || !item.scopedPolicyPublications.every(inWindow))),
  )) throw ConsoleAPIError.invalidResponse()
  return { ...page, checkInWindow: { startsAt: window.startsAt, ...(publications === undefined ? {} : { policyPublications: publications }) } }
}

function isFleetPostureChange(value: unknown): boolean {
  const record = exactResponseRecord(value, ['check', 'state', 'changedAt'])
  return fleetPostureChecks.some((check) => check === record.check) &&
    fleetPostureStates.some((state) => state === record.state) && isTimestamp(record.changedAt)
}

function isFleetDiskSample(value: unknown): boolean {
  const record = exactResponseRecord(value, ['freeBytes', 'collectedAt'])
  return typeof record.freeBytes === 'number' && Number.isSafeInteger(record.freeBytes) &&
    record.freeBytes >= 0 && isUTCTimestamp(record.collectedAt)
}

function parseDeviceSummary(value: unknown, requireEvaluation: boolean): DeviceSummary {
  const record = responseRecord(value, ownerDeviceParserFields.required, ownerDeviceParserFields.optional)
  const active = record.authorityStatus === 'active'
  const retired = record.retiredAt !== null || record.retiredByOwnerUserId !== null
  if (!isUUID(record.id) || typeof record.name !== 'string' || !isNullableString(record.placement) ||
      (record.platform !== 'macos' && record.platform !== 'linux') ||
		(!active && record.authorityStatus !== 'revoked') || !isTimestamp(record.lastSeenAt) || !isTimestamp(record.createdAt) ||
		!((record.enrollmentApprovalSource === 'interactive' && isUUID(record.approvingOwnerUserId)) ||
		  (record.enrollmentApprovalSource === 'preauthorized' && record.approvingOwnerUserId === null)) ||
		(active ? record.liveness !== 'current' && record.liveness !== 'stale' && record.liveness !== 'never-seen' : record.liveness !== null) ||
      (active ? record.revokedAt !== null : !isTimestamp(record.revokedAt)) ||
      (active ? retired : retired && (!isTimestamp(record.retiredAt) || !isUUID(record.retiredByOwnerUserId))) ||
      (retired && record.revokedAt !== record.retiredAt) ||
      !(record.sourceVersions === null || isDeviceSourceVersions(record.sourceVersions)) ||
      !(record.runtimeSurfaceStatus === null || isRuntimeSurfaceStatus(record.runtimeSurfaceStatus)) ||
      (record.linuxFormulaExecutor !== undefined && (!requireEvaluation || record.platform !== 'linux' || typeof record.linuxFormulaExecutor !== 'boolean')) ||
      (record.scriptReadiness !== undefined && (!requireEvaluation ||
        (record.platform === 'macos' ? !isScriptReadiness(record.scriptReadiness) : record.scriptReadiness !== null))) ||
      !(record.endpointUpdateVariant === 'test' || record.endpointUpdateVariant === 'production') ||
		!(record.facts === null || isDeviceFactsSummary(record.facts, record.platform === 'linux')) ||
		!(record.mdmEnrolment === null || isMDMEnrolmentSummary(record.mdmEnrolment)) ||
		!(record.ddmFacts === null || isDDMEnrolmentFacts(record.ddmFacts)) ||
      !(record.approvingOwnerDisplayName === undefined || isNullableString(record.approvingOwnerDisplayName)) ||
      [record.deviceName, record.logicalName, record.modelName].some((field) => field !== undefined && !isNullableString(field)) ||
      [record.assignedUser, record.assetTag, record.department, record.location].some((field) => field !== undefined && typeof field !== 'string') ||
      !(record.updateRing === undefined || record.updateRing === 'canary' || record.updateRing === 'early' || record.updateRing === 'broad') ||
      (record.checkInHours !== undefined && (requireEvaluation || !active || typeof record.checkInHours !== 'string' ||
        record.checkInHours.length !== fleetCheckInHours || /[^.+]/.test(record.checkInHours))) ||
      (record.postureChanges !== undefined && (record.checkInHours === undefined || !Array.isArray(record.postureChanges) ||
        record.postureChanges.length > fleetPostureChecks.length || !record.postureChanges.every(isFleetPostureChange))) ||
      (record.disk !== undefined && (record.checkInHours === undefined || !isFleetDiskSample(record.disk))) ||
      (record.scopedPolicyPublications !== undefined && (record.checkInHours === undefined || !Array.isArray(record.scopedPolicyPublications) ||
        record.scopedPolicyPublications.length > fleetCheckInHours)) ||
      (requireEvaluation ? record.livenessEvaluation === undefined : record.livenessEvaluation !== undefined)) throw ConsoleAPIError.invalidResponse()
  if (record.livenessEvaluation !== undefined) parseLivenessEvaluation(record.livenessEvaluation)
  return record as unknown as DeviceSummary
}

function isScriptReadiness(value: unknown): boolean {
  const { state, reportedAt, runnerVersion, waitingForRoom, waitingForUser, clockBehind, droppedResults, lastRefusal, signingHold } = exactResponseRecord(value, [
    'state', 'reportedAt', 'runnerVersion', 'waitingForRoom', 'waitingForUser', 'clockBehind', 'droppedResults', 'lastRefusal', 'signingHold',
  ])
  if (signingHold !== null && signingHold !== 'key-unknown' && signingHold !== 'key-retired' && signingHold !== 'key-lost') return false
  if (![waitingForRoom, waitingForUser, droppedResults].every((count) => Number.isSafeInteger(count) && (count as number) >= 0) ||
      typeof clockBehind !== 'boolean') return false
  if (state === 'agent-update-needed') return reportedAt === null && runnerVersion === null && lastRefusal === null && signingHold === null
  return scriptRunnerStates.includes(state) && isUTCTimestamp(reportedAt) && typeof runnerVersion === 'string' &&
    (lastRefusal === null || (scriptWorkRefusals as readonly unknown[]).includes(lastRefusal))
}

function isMDMInactivity(value: unknown): boolean {
  const record = exactResponseRecord(value, ['lastSeenAt', 'hiddenByDefault'])
  return isUTCTimestamp(record.lastSeenAt) && typeof record.hiddenByDefault === 'boolean'
}

function isMDMEnrolmentSummary(value: unknown): boolean {
  try {
    const record = responseRecord(value, ['status', 'supervised'], ['enrolmentId', 'inactivity'])
    return (record.status === 'enrolled' || record.status === 'inactive' || record.status === 'ambiguous') &&
      isNullableBoolean(record.supervised) && (record.status === 'enrolled' || record.supervised === null) &&
      (record.enrolmentId === undefined || (record.status === 'enrolled' && isCanonicalUUID(record.enrolmentId))) &&
      (record.inactivity === undefined || (record.status === 'enrolled' && isMDMInactivity(record.inactivity)))
  } catch {
    return false
  }
}

function isDeviceFactsSummary(value: unknown, linux: boolean): value is DeviceFactsSummary {
	try {
		const record = exactResponseRecord(value, ['observationId', 'collectedAt', 'acceptedAt', 'status', 'osVersion', 'osBuild', 'modelIdentifier', 'marketingName', 'architecture', 'serialNumber', ...(linux ? ['distributionId'] : [])])
		return isCanonicalUUID(record.observationId) && isTimestamp(record.collectedAt) && isTimestamp(record.acceptedAt) &&
			(record.status === 'current' || record.status === 'stale') && typeof record.osVersion === 'string' && typeof record.osBuild === 'string' &&
			(linux ? record.osBuild === '' && isNullableString(record.distributionId) : record.osVersion !== '' && record.osBuild !== '') && isNullableString(record.modelIdentifier) && isNullableString(record.marketingName) &&
			(record.architecture === 'arm64' || record.architecture === 'x86_64') && isNullableString(record.serialNumber)
	} catch {
		return false
	}
}

function bindDeviceSummary(value: unknown, deviceId: string): DeviceSummary {
  const result = parseDeviceSummary(value, true)
  if (result.id !== deviceId) throw ConsoleAPIError.invalidResponse()
  return result
}

function parseLivenessEvaluation(value: unknown): LivenessEvaluation {
  const record = exactResponseRecord(value, ['policyRevision', 'evaluatedAt', 'staleCutoff'])
  if (!isPositiveCount(record.policyRevision) || !isTimestamp(record.evaluatedAt) || !isTimestamp(record.staleCutoff) || Date.parse(record.staleCutoff) >= Date.parse(record.evaluatedAt)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as LivenessEvaluation
}

function canonicalRetirementDeviceIDs(deviceIds: readonly string[]): readonly string[] {
  if (deviceIds.length === 0 || deviceIds.some((deviceId) => !isCanonicalUUID(deviceId)) || new Set(deviceIds).size !== deviceIds.length) throw ConsoleAPIError.invalidResponse()
  return [...deviceIds].sort()
}

function parseDeviceRetirementResult(value: unknown, expectedDeviceIds: readonly string[]): DeviceRetirementResult {
  const record = exactResponseRecord(value, ['messageType', 'protocolVersion', 'receipt'])
  const receipt = exactResponseRecord(record.receipt, ['schemaVersion', 'retirementId', 'retiredByOwnerUserId', 'committedAt', 'publicState', 'members'])
  if (record.messageType !== 'device-retirement-result' || record.protocolVersion !== 1 || receipt.schemaVersion !== 1 ||
      !isCanonicalUUID(receipt.retirementId) || !isCanonicalUUID(receipt.retiredByOwnerUserId) || !isPositiveCount(receipt.committedAt) ||
      receipt.publicState !== 'retired' || !Array.isArray(receipt.members) || receipt.members.length !== expectedDeviceIds.length) throw ConsoleAPIError.invalidResponse()
  const members = receipt.members.map((value) => {
    const member = exactResponseRecord(value, ['deviceId', 'authorityVersion'])
    if (!isCanonicalUUID(member.deviceId) || !isPositiveCount(member.authorityVersion)) throw ConsoleAPIError.invalidResponse()
    return member as unknown as DeviceRetirementMember
  })
  if (members.some((member, index) => member.deviceId !== expectedDeviceIds[index])) throw ConsoleAPIError.invalidResponse()
  return { messageType: 'device-retirement-result', protocolVersion: 1, receipt: { ...receipt, members } as unknown as DeviceRetirementReceipt }
}

function parsePolicyView(value: unknown): PolicyView {
  const record = exactResponseRecord(value, ['policy'])
  return { policy: parsePolicyDocument(record.policy) }
}

function parsePolicyDocument(value: unknown): PolicyTermsDocument {
  const record = responseRecord(value, ['id', 'revision', 'activatedAt', 'activatedByOwnerUserId', 'administratorContact', 'formulae', 'casks', 'forbiddenLicences', 'forbiddenPackages', 'allowedTaps', 'tapTrustTerms'], ['upgradeSafety'])
  const baseline = record.id === null && record.revision === 0 && record.activatedAt === null && record.activatedByOwnerUserId === null
  const activated = isUUID(record.id) && isPositiveCount(record.revision) && isTimestamp(record.activatedAt) && isUUID(record.activatedByOwnerUserId)
  if ((!baseline && !activated)) throw ConsoleAPIError.invalidResponse()
  return { id: record.id as string | null, revision: record.revision as number, activatedAt: record.activatedAt as string | null, activatedByOwnerUserId: record.activatedByOwnerUserId as string | null, administratorContact: parsePolicyAdministratorContact(record.administratorContact), formulae: parsePolicySection(record.formulae), casks: parsePolicySection(record.casks), forbiddenLicences: parsePolicyTermStrings(record.forbiddenLicences), forbiddenPackages: parsePolicyPackageReferences(record.forbiddenPackages), allowedTaps: parsePolicyTermStrings(record.allowedTaps), tapTrustTerms: parsePolicyTapTrustTerms(record.tapTrustTerms), ...(record.upgradeSafety === undefined ? {} : { upgradeSafety: parseUpgradeSafetyIntent(record.upgradeSafety) }) }
}

function parseUpgradeSafetyIntent(value: unknown): UpgradeSafetyIntent {
  const record = exactResponseRecord(value, ['quietHours', 'packages'])
  const { startMinute, endMinute, timeZone } = exactResponseRecord(record.quietHours, ['startMinute', 'endMinute', 'timeZone'])
  if (!isCount(startMinute) || !isCount(endMinute) || typeof timeZone !== 'string' || timeZone === '' || !Array.isArray(record.packages)) throw ConsoleAPIError.invalidResponse()
  const packages = record.packages.map((item): UpgradeSafetyIntent['packages'][number] => {
    const rule = exactResponseRecord(item, ['package', 'targetVersion', 'blockingBehavior', 'blockingProcesses', 'deadlineOffsetSeconds'])
    const { targetVersion, blockingBehavior, deadlineOffsetSeconds } = rule
    if (typeof targetVersion !== 'string' || targetVersion === '' || !isNullableCount(deadlineOffsetSeconds) ||
        (blockingBehavior !== 'defer' && blockingBehavior !== 'notify-then-proceed' && blockingBehavior !== 'proceed') ||
        !Array.isArray(rule.blockingProcesses)) throw ConsoleAPIError.invalidResponse()
    const blockingProcesses = rule.blockingProcesses.map((item): UpgradeSafetyIntent['packages'][number]['blockingProcesses'][number] => {
      const { kind, value } = exactResponseRecord(item, ['kind', 'value'])
      if (kind !== 'bundle-identifier' || typeof value !== 'string' || value === '') throw ConsoleAPIError.invalidResponse()
      return { kind, value }
    })
    const [ref] = parsePolicyPackageReferences([rule.package])
    if (ref === undefined || ref.identity === '' || (blockingBehavior === 'defer' && blockingProcesses.length === 0)) throw ConsoleAPIError.invalidResponse()
    return { package: ref, targetVersion, blockingBehavior, blockingProcesses, deadlineOffsetSeconds }
  })
  return { quietHours: { startMinute, endMinute, timeZone }, packages }
}

function parsePolicyTermStrings(value: unknown): readonly string[] {
  if (!isStringArray(value)) throw ConsoleAPIError.invalidResponse()
  return value
}

function parsePolicyTapTrustTerms(value: unknown): PolicyTermsDocument['tapTrustTerms'] {
  if (!Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  return value.map((item) => {
    const record = exactResponseRecord(item, ['identity', 'remote'])
    if (typeof record.identity !== 'string' || typeof record.remote !== 'string') throw ConsoleAPIError.invalidResponse()
    return { identity: record.identity, remote: record.remote }
  })
}

function parsePolicyPackageReferences(value: unknown): readonly PolicyPackageReference[] {
  if (!Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  return value.map((item) => {
    const record = exactResponseRecord(item, ['kind', 'identity'])
    if ((record.kind !== 'formula' && record.kind !== 'cask') || typeof record.identity !== 'string') throw ConsoleAPIError.invalidResponse()
    return record as unknown as PolicyPackageReference
  })
}

function parsePolicyAdministratorContact(value: unknown): PolicyAdministratorContact | null {
  if (value === null) return null
  const record = exactResponseRecord(value, ['email'])
  if (typeof record.email !== 'string') throw ConsoleAPIError.invalidResponse()
  return { email: record.email }
}

function parsePolicySection(value: unknown): PolicySection {
  const record = exactResponseRecord(value, ['admission', 'allowed', 'required', 'prohibited'])
  if ((record.admission !== 'open' && record.admission !== 'allowlist') || !isStringArray(record.allowed) || !isStringArray(record.required) || !isStringArray(record.prohibited)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as PolicySection
}

function parseOIDCConnectionView(value: unknown): OIDCConnectionView {
  const record = exactResponseRecord(value, ['connection'])
  return { connection: record.connection === null ? null : parseOIDCConnection(record.connection) }
}

function parseOIDCConnection(value: unknown): OIDCConnection {
  const record = exactResponseRecord(value, ['issuer', 'clientId', 'redirectUri', 'jitEnabled', 'revision', 'secretReferenceConfigured'])
  if (!isHTTPSURL(record.issuer) || typeof record.clientId !== 'string' || record.clientId === '' || !isHTTPSURL(record.redirectUri) ||
      typeof record.jitEnabled !== 'boolean' || !isPositiveCount(record.revision) || typeof record.secretReferenceConfigured !== 'boolean') throw ConsoleAPIError.invalidResponse()
  return record as unknown as OIDCConnection
}

function parseAdmissionQuotaView(value: unknown): AdmissionQuotaView {
  const record = exactResponseRecord(value, ['items', 'usage'])
  if (!Array.isArray(record.items) || !Array.isArray(record.usage)) throw ConsoleAPIError.invalidResponse()
  return { items: record.items.map(parseAdmissionQuotaItem), usage: record.usage.map(parseAccountQuotaUsage) }
}

function parseAdmissionQuotaItem(value: unknown): AdmissionQuotaItem {
  const record = exactResponseRecord(value, ['surface', 'state', 'retryAt'])
  if (!isAdmissionQuotaSurface(record.surface) || !isAdmissionQuotaState(record.state) || !isNullableTimestamp(record.retryAt)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as AdmissionQuotaItem
}

function parseAccountQuotaUsage(value: unknown): AccountQuotaUsage {
  const record = exactResponseRecord(value, ['scope', 'consumption', 'ceiling', 'windowEndsAt'])
  if (record.scope !== 'account-email-sends' ||
      !isCount(record.consumption) || !isCount(record.ceiling) || record.consumption > record.ceiling || !isNullableTimestamp(record.windowEndsAt)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as AccountQuotaUsage
}

function parseRetentionPolicyView(value: unknown): RetentionPolicyView {
  const record = exactResponseRecord(value, ['policy'])
  return { policy: parseRetentionPolicy(record.policy) }
}

function parseRetentionPreview(value: unknown): RetentionPreview {
  const record = exactResponseRecord(value, ['policy', 'items'])
  if (!Array.isArray(record.items)) throw ConsoleAPIError.invalidResponse()
  return { policy: parseRetentionPolicy(record.policy), items: record.items.map(parseRetentionPreviewItem) }
}

function parseRetentionPolicy(value: unknown): RetentionPolicy {
  const record = exactResponseRecord(value, ['rawEvidenceRetentionDays', 'historyRetentionDays', 'maintenanceCadenceSeconds', 'maintenanceBatchSize', 'revision'])
  if (!isCount(record.rawEvidenceRetentionDays) || !isCount(record.historyRetentionDays) || !isPositiveCount(record.maintenanceCadenceSeconds) || !isPositiveCount(record.maintenanceBatchSize) || !isPositiveCount(record.revision)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as RetentionPolicy
}

function parseRetentionPreviewItem(value: unknown): RetentionPreviewItem {
  const record = exactResponseRecord(value, ['retentionClass', 'cutoffAt', 'affectedCount'])
  if ((record.retentionClass !== 'raw-inventory-evidence' && record.retentionClass !== 'normalized-inventory-history') || !isTimestamp(record.cutoffAt) || !isCount(record.affectedCount)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as RetentionPreviewItem
}

function parseMaintenanceHealthView(value: unknown): MaintenanceHealthView {
  const record = exactResponseRecord(value, ['domains'])
  if (!Array.isArray(record.domains)) throw ConsoleAPIError.invalidResponse()
  const domains = record.domains.map(parseMaintenanceHealthDomain)
  // ADE is present only when an actual ADE server is configured.
  // The invitation job is absent once the identity provider is the only way in.
  const fixed = domains.some((item) => item.domain === 'invitation') ? maintenanceDomains : maintenanceDomains.filter((domain) => domain !== 'invitation')
  const expected = domains.some((item) => item.domain === 'ade_device_sync') ? [...fixed, 'ade_device_sync'] : fixed
  if (domains.length !== expected.length || !domains.every((item, index) => item.domain === expected[index])) throw ConsoleAPIError.invalidResponse()
  return { domains }
}

function parseMaintenanceHealthDomain(value: unknown): MaintenanceHealthDomain {
  const record = exactResponseRecord(value, ['domain', 'receiptState', 'lastCompletedAt', 'cursorState', 'leaseState', 'dueState', 'lastErrorClass', 'lastErrorAt', 'backlogState'])
  if (!isMaintenanceDomain(record.domain) || !isMaintenanceReceiptState(record.receiptState) || !isNullableUTCTimestamp(record.lastCompletedAt) ||
      !isMaintenanceCursorState(record.cursorState) || !isMaintenanceLeaseState(record.leaseState) || !isMaintenanceDueState(record.dueState) ||
      !isMaintenanceLastErrorClass(record.lastErrorClass) || !isNullableUTCTimestamp(record.lastErrorAt) || !isMaintenanceBacklogState(record.backlogState) ||
      (record.receiptState === 'absent' ? record.lastCompletedAt !== null : record.lastCompletedAt === null) ||
	  (record.receiptState === 'absent' ? record.backlogState !== 'unknown' : record.backlogState === 'unknown') ||
	  (record.lastErrorClass === 'none' ? record.lastErrorAt !== null : record.lastErrorAt === null) ||
	  (record.cursorState === 'uninitialized' ? record.leaseState !== 'none' || (record.dueState !== 'unknown' && record.dueState !== 'not-configured') : record.dueState === 'unknown' || record.dueState === 'not-configured') ||
	  (record.cursorState === 'scheduled' && record.leaseState !== 'none') ||
	  (record.leaseState !== 'none' && record.cursorState !== 'run-attached')) throw ConsoleAPIError.invalidResponse()
  return record as unknown as MaintenanceHealthDomain
}

function parseRetentionPolicyUpdateResult(value: unknown): RetentionPolicyUpdateResult {
	const record = exactResponseRecord(value, ['status', 'policy'])
	if (record.status !== 'updated' && record.status !== 'replayed') throw ConsoleAPIError.invalidResponse()
	return { status: record.status, policy: parseRetentionPolicy(record.policy) }
}

function parseHomebrewInventory(value: unknown): HomebrewInventory {
  const record = exactResponseRecord(value, ['deviceId', 'collectedAt', 'acceptedAt', 'catalogueMetadata', 'catalogueMetadataComplete', 'items', 'itemsComplete', 'nextCursor'])
  if (!isUUID(record.deviceId) || !isTimestamp(record.collectedAt) || !isTimestamp(record.acceptedAt) ||
      !Array.isArray(record.catalogueMetadata) || typeof record.catalogueMetadataComplete !== 'boolean' ||
      !Array.isArray(record.items) || typeof record.itemsComplete !== 'boolean' || !isNullableString(record.nextCursor)) throw ConsoleAPIError.invalidResponse()
  return {
    deviceId: record.deviceId, collectedAt: record.collectedAt, acceptedAt: record.acceptedAt,
    catalogueMetadata: record.catalogueMetadata.map(parseCatalogueMetadata), catalogueMetadataComplete: record.catalogueMetadataComplete,
    items: record.items.map(parseInventoryItem), itemsComplete: record.itemsComplete, nextCursor: record.nextCursor,
  }
}

function bindHomebrewInventory(value: unknown, deviceId: string): HomebrewInventory {
  const result = parseHomebrewInventory(value)
  if (result.deviceId !== deviceId) throw ConsoleAPIError.invalidResponse()
  return result
}

function parseHomebrewCompliance(value: unknown): HomebrewCompliance {
  const record = responseRecord(value, ['deviceId', 'status', 'firstViolationAt', 'lastViolationAt', 'latestExecutionId', 'latestOutcome'], ['latestViolation'])
  if (!isUUID(record.deviceId) || !isComplianceStatus(record.status) || !isNullableTimestamp(record.firstViolationAt) || !isNullableTimestamp(record.lastViolationAt) ||
      !(record.latestExecutionId === null || isUUID(record.latestExecutionId)) || !(record.latestOutcome === null || isContainmentOutcome(record.latestOutcome))) throw ConsoleAPIError.invalidResponse()
  if (Object.hasOwn(record, 'latestViolation')) {
    const violation = exactResponseRecord(record.latestViolation, ['executionId', 'outcome'])
    if (record.status !== 'non-compliant' || record.lastViolationAt === null ||
        !isUUID(violation.executionId) || (violation.outcome !== 'containment-breach' && violation.outcome !== 'containment-unknown')) throw ConsoleAPIError.invalidResponse()
  }
  return record as unknown as HomebrewCompliance
}

function parseHomebrewBreachReview(value: unknown): HomebrewBreachReview {
  const record = exactResponseRecord(value, ['executionId', 'outcome', 'acceptedAt', 'operation', 'targetKind',
    'targetIdentity', 'inventoryCollectedAt', 'changes', 'statusAfterClearance', 'smartGroupChanges'])
  if (!isUUID(record.executionId) || (record.outcome !== 'containment-breach' && record.outcome !== 'containment-unknown') ||
      !isTimestamp(record.acceptedAt) || !isNullableTimestamp(record.inventoryCollectedAt) ||
      (record.operation !== 'install' && record.operation !== 'upgrade' && record.operation !== 'uninstall') ||
      !isPackageKind(record.targetKind) || typeof record.targetIdentity !== 'string' ||
      (record.statusAfterClearance !== 'compliant' && record.statusAfterClearance !== 'not-evaluated') ||
      !Array.isArray(record.changes) || !Array.isArray(record.smartGroupChanges)) throw ConsoleAPIError.invalidResponse()
  for (const value of record.changes) {
    const change = exactResponseRecord(value, ['kind', 'identity', 'changeKind', 'admission', 'presence'])
    if (!isPackageKind(change.kind) || typeof change.identity !== 'string' ||
        (change.changeKind !== 'added' && change.changeKind !== 'changed' && change.changeKind !== 'removed') ||
        (change.admission !== 'admitted' && change.admission !== 'denied') ||
        (change.presence !== 'unknown' && change.presence !== 'installed' && change.presence !== 'not-installed') ||
        (change.presence === 'unknown') !== (record.inventoryCollectedAt === null)) throw ConsoleAPIError.invalidResponse()
  }
  for (const value of record.smartGroupChanges) {
    const move = exactResponseRecord(value, ['groupId', 'groupName', 'change'])
    if (!isUUID(move.groupId) || typeof move.groupName !== 'string' ||
        (move.change !== 'join' && move.change !== 'leave' && move.change !== 'unavailable')) throw ConsoleAPIError.invalidResponse()
  }
  return record as unknown as HomebrewBreachReview
}

function parseHomebrewBreachClearance(value: unknown, executionId: string): void {
  const receipt = exactResponseRecord(value, ['executionId'])
  if (receipt.executionId !== executionId) throw ConsoleAPIError.invalidResponse()
}

function parseDiagnosticsConfiguration(value: unknown, sourceRequired: boolean): DiagnosticsConfiguration {
  const record = responseRecord(value, ['levels', 'issuedAt', 'expiresAt'], ['source'])
  const levels = exactResponseRecord(record.levels, ['daemon', 'containment', 'rootHelper'])
  const validLevel = (level: unknown): level is DiagnosticsLevel => level === 'error' || level === 'info' || level === 'debug'
  const validSource = (source: unknown): source is DiagnosticsSource => source === 'device' || source === 'group' || source === 'fleet' || source === 'default'
  if (!validLevel(levels.daemon) || !validLevel(levels.containment) || !validLevel(levels.rootHelper) ||
      !isPositiveCount(record.issuedAt) || !isPositiveCount(record.expiresAt) || record.expiresAt <= record.issuedAt ||
      (sourceRequired ? !validSource(record.source) : record.source !== undefined)) throw ConsoleAPIError.invalidResponse()
  return {
    levels: { daemon: levels.daemon, containment: levels.containment, rootHelper: levels.rootHelper },
    issuedAt: record.issuedAt,
    expiresAt: record.expiresAt,
    ...(sourceRequired ? { source: record.source as DiagnosticsSource } : {}),
  }
}

function parseDiagnosticsOverridePage(value: unknown): DiagnosticsOverridePage {
  const record = exactResponseRecord(value, ['groups', 'devices', 'nextGroupCursor', 'nextDeviceCursor'])
  if (!Array.isArray(record.groups) || !Array.isArray(record.devices) ||
      !(record.nextGroupCursor === null || isCanonicalUUID(record.nextGroupCursor)) ||
      !(record.nextDeviceCursor === null || isCanonicalUUID(record.nextDeviceCursor))) throw ConsoleAPIError.invalidResponse()
  const parseEntry = (value: unknown): DiagnosticsOverrideEntry => {
    const item = exactResponseRecord(value, ['id', 'name', 'levels', 'issuedAt', 'expiresAt'])
    if (!isCanonicalUUID(item.id) || typeof item.name !== 'string' || item.name.trim() === '') throw ConsoleAPIError.invalidResponse()
    return { id: item.id, name: item.name, ...parseDiagnosticsConfiguration({ levels: item.levels, issuedAt: item.issuedAt, expiresAt: item.expiresAt }, false) }
  }
  const groups = record.groups.map(parseEntry)
  const devices = record.devices.map(parseEntry)
  const unique = (items: readonly DiagnosticsOverrideEntry[]) => new Set(items.map((item) => item.id)).size === items.length
  if (!unique(groups) || !unique(devices)) throw ConsoleAPIError.invalidResponse()
  return { groups, devices, nextGroupCursor: record.nextGroupCursor, nextDeviceCursor: record.nextDeviceCursor }
}

function bindHomebrewCompliance(value: unknown, deviceId: string): HomebrewCompliance {
  const result = parseHomebrewCompliance(value)
  if (result.deviceId !== deviceId) throw ConsoleAPIError.invalidResponse()
  return result
}

function parseHomebrewInventoryHistory(value: unknown): HomebrewInventoryHistory {
  return parseDevicePage(value, parseInventoryHistoryItem) as HomebrewInventoryHistory
}

function parseHomebrewInventoryHistoryDiff(value: unknown): HomebrewInventoryHistoryDiff {
  const record = exactResponseRecord(value, ['deviceId', 'fromObservationId', 'toObservationId', 'changesComplete', 'changes', 'nextCursor'])
  if (!isUUID(record.deviceId) || !isUUID(record.fromObservationId) || !isUUID(record.toObservationId) ||
      typeof record.changesComplete !== 'boolean' || !Array.isArray(record.changes) || !isNullableString(record.nextCursor)) throw ConsoleAPIError.invalidResponse()
  return { deviceId: record.deviceId, fromObservationId: record.fromObservationId, toObservationId: record.toObservationId, changesComplete: record.changesComplete, changes: record.changes.map(parseInventoryPackageChange), nextCursor: record.nextCursor }
}

function bindHomebrewInventoryHistoryDiff(value: unknown, deviceId: string, fromObservationId: string, toObservationId: string): HomebrewInventoryHistoryDiff {
  const result = parseHomebrewInventoryHistoryDiff(value)
  if (result.deviceId !== deviceId || result.fromObservationId !== fromObservationId || result.toObservationId !== toObservationId) throw ConsoleAPIError.invalidResponse()
  return result
}

function parsePackageCurrentDevicePage(value: unknown): PackageCurrentDevicePage {
  const record = exactResponseRecord(value, ['kind', 'identity', 'items', 'nextCursor'])
  if (!isPackageKind(record.kind) || typeof record.identity !== 'string' || !Array.isArray(record.items) || !isNullableString(record.nextCursor)) throw ConsoleAPIError.invalidResponse()
  return { kind: record.kind, identity: record.identity, items: record.items.map(parsePackageCurrentDevice), nextCursor: record.nextCursor }
}

function bindPackageCurrentDevicePage(value: unknown, kind: PackageKind, identity: string): PackageCurrentDevicePage {
  const result = parsePackageCurrentDevicePage(value)
  if (result.kind !== kind || result.identity !== identity) throw ConsoleAPIError.invalidResponse()
  return result
}

function parsePackageHistoryEventPage(value: unknown): PackageHistoryEventPage {
  const record = exactResponseRecord(value, ['kind', 'identity', 'items', 'nextCursor'])
  if (!isPackageKind(record.kind) || typeof record.identity !== 'string' || !Array.isArray(record.items) || !isNullableString(record.nextCursor)) throw ConsoleAPIError.invalidResponse()
  return { kind: record.kind, identity: record.identity, items: record.items.map(parsePackageHistoryEvent), nextCursor: record.nextCursor }
}

function bindPackageHistoryEventPage(value: unknown, kind: PackageKind, identity: string): PackageHistoryEventPage {
  const result = parsePackageHistoryEventPage(value)
  if (result.kind !== kind || result.identity !== identity) throw ConsoleAPIError.invalidResponse()
  return result
}

function parseHomebrewComplianceHistory(value: unknown): HomebrewComplianceHistory {
  return parseDevicePage(value, parseComplianceHistoryItem) as HomebrewComplianceHistory
}

function parseDeviceTimeline(value: unknown): DeviceTimeline {
  return parseDevicePage(value, parseTimelineItem) as DeviceTimeline
}

function parseDevicePage<T>(value: unknown, parseItem: (value: unknown) => T): { readonly deviceId: string, readonly items: readonly T[], readonly nextCursor: string | null } {
  const record = exactResponseRecord(value, ['deviceId', 'items', 'nextCursor'])
  if (!isUUID(record.deviceId) || !Array.isArray(record.items) || !isNullableString(record.nextCursor)) throw ConsoleAPIError.invalidResponse()
  return { deviceId: record.deviceId, items: record.items.map(parseItem), nextCursor: record.nextCursor }
}

function bindDevicePage<T extends { readonly deviceId: string }>(page: T, deviceId: string): T {
  if (page.deviceId !== deviceId) throw ConsoleAPIError.invalidResponse()
  return page
}

function parseCatalogueMetadata(value: unknown): HomebrewInventoryCatalogueMetadata {
  const record = exactResponseRecord(value, ['kind', 'identity', 'displayName', 'description', 'homepage', 'availableVersion', 'availability'])
  const availability = exactResponseRecord(record.availability, ['platform', 'architecture', 'status', 'bottleTag'])
  if (!isPackageKind(record.kind) || typeof record.identity !== 'string' || typeof record.displayName !== 'string' ||
      !isNullableString(record.description) || !isNullableString(record.homepage) || !isNullableString(record.availableVersion) ||
      (availability.platform !== 'macos' && availability.platform !== 'linux') ||
      (availability.architecture !== 'arm64' && availability.architecture !== 'x86_64') ||
      (availability.status !== 'bottle' && availability.status !== 'no-bottle' && availability.status !== 'hard-refused') ||
      !isNullableString(availability.bottleTag) ||
      (availability.status === 'bottle') !== (availability.bottleTag !== null) ||
      (availability.status === 'hard-refused' &&
        (record.kind !== 'cask' || availability.platform !== 'linux' || availability.bottleTag !== null)) ||
      (record.kind === 'formula' && availability.status === 'hard-refused') ||
      (record.kind === 'cask' && availability.platform === 'linux' && availability.status !== 'hard-refused')) throw ConsoleAPIError.invalidResponse()
  return record as unknown as HomebrewInventoryCatalogueMetadata
}

function parseInventoryItem(value: unknown): HomebrewInventoryItem {
  const record = exactResponseRecord(value, ['kind', 'tap', 'token', 'installedVersions', 'currentVersion', 'outdated'])
  if (!isPackageKind(record.kind) || !isNullableString(record.tap) || typeof record.token !== 'string' || !isStringArray(record.installedVersions) ||
      !isNullableString(record.currentVersion) || typeof record.outdated !== 'boolean') throw ConsoleAPIError.invalidResponse()
  return record as unknown as HomebrewInventoryItem
}

function parseInventoryHistoryItem(value: unknown): HomebrewInventoryHistoryItem {
  const record = exactResponseRecord(value, ['observationId', 'collectedAt', 'acceptedAt', 'lastSeenCollectedAt', 'lastSeenAcceptedAt', 'agentVersion', 'homebrewVersion', 'workbrewVersion', 'projectionOutcome', 'changesComplete'])
  if (!isUUID(record.observationId) || !isTimestamp(record.collectedAt) || !isTimestamp(record.acceptedAt) || !isTimestamp(record.lastSeenCollectedAt) || !isTimestamp(record.lastSeenAcceptedAt) ||
      typeof record.agentVersion !== 'string' || typeof record.homebrewVersion !== 'string' || !isNullableString(record.workbrewVersion) ||
      (record.projectionOutcome !== 'baseline' && record.projectionOutcome !== 'advanced-changed') || typeof record.changesComplete !== 'boolean') throw ConsoleAPIError.invalidResponse()
  return record as unknown as HomebrewInventoryHistoryItem
}

function parseInventoryPackageChange(value: unknown): HomebrewInventoryPackageChange {
  const record = exactResponseRecord(value, ['kind', 'identity', 'changeKind', 'beforeInstalledVersions', 'afterInstalledVersions', 'beforeInstalledVersionCount', 'afterInstalledVersionCount', 'versionsComplete'])
  if (!isPackageKind(record.kind) || typeof record.identity !== 'string' || !isChangeKind(record.changeKind) || !isStringArray(record.beforeInstalledVersions) || !isStringArray(record.afterInstalledVersions) ||
      !isCount(record.beforeInstalledVersionCount) || !isCount(record.afterInstalledVersionCount) || typeof record.versionsComplete !== 'boolean' ||
      (record.versionsComplete && (record.beforeInstalledVersionCount !== record.beforeInstalledVersions.length || record.afterInstalledVersionCount !== record.afterInstalledVersions.length)) ||
      (!record.versionsComplete && (record.beforeInstalledVersionCount < record.beforeInstalledVersions.length || record.afterInstalledVersionCount < record.afterInstalledVersions.length))) throw ConsoleAPIError.invalidResponse()
  return record as unknown as HomebrewInventoryPackageChange
}

function parsePackageCurrentDevice(value: unknown): PackageCurrentDevice {
  const record = exactResponseRecord(value, ['deviceId', 'deviceName', 'firstObservedAt'])
  if (!isUUID(record.deviceId) || typeof record.deviceName !== 'string' || !isTimestamp(record.firstObservedAt)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as PackageCurrentDevice
}

function parsePackageHistoryEvent(value: unknown): PackageHistoryEvent {
  const record = exactResponseRecord(value, ['deviceId', 'deviceName', 'observationId', 'changeKind', 'occurredAt', 'beforeInstalledVersions', 'afterInstalledVersions', 'beforeInstalledVersionCount', 'afterInstalledVersionCount', 'versionsComplete'])
  if (!isUUID(record.deviceId) || typeof record.deviceName !== 'string' || !isUUID(record.observationId) || !isChangeKind(record.changeKind) || !isTimestamp(record.occurredAt) ||
      !hasValidVersionDetail(record.beforeInstalledVersions, record.afterInstalledVersions, record.beforeInstalledVersionCount, record.afterInstalledVersionCount, record.versionsComplete)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as PackageHistoryEvent
}

function parseFleetPackagePage(value: unknown): FleetPackagePage {
	const record = exactResponseRecord(value, ['items', 'truncated'])
	if (!Array.isArray(record.items) || typeof record.truncated !== 'boolean') throw ConsoleAPIError.invalidResponse()
	return { items: record.items.map(parseFleetPackage), truncated: record.truncated }
}
function parseFleetPackage(value: unknown): FleetPackage {
  const record = responseRecord(value, ['kind', 'identity', 'devicesInstalled', 'outdatedDevices', 'dependencyCount', 'dependentCount', 'installation', 'asOf'], ['versionSummary'])
  if (record.versionSummary !== undefined) parseFleetPackageVersionSummary(record.versionSummary)
  if (!isPackageKind(record.kind) || typeof record.identity !== 'string' || record.identity === '' || !isPositiveCount(record.devicesInstalled) || !isCount(record.outdatedDevices) || record.outdatedDevices > record.devicesInstalled || !isCount(record.dependencyCount) || !isCount(record.dependentCount) || (record.installation !== 'explicit' && record.installation !== 'transitive') || !isUTCTimestamp(record.asOf)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as FleetPackage
}

function parseFleetPackageVersionSummary(value: unknown): void {
  const record = exactResponseRecord(value, ['installed', 'current', 'unknownCurrentEndpoints', 'truncated'])
  if (!isCount(record.unknownCurrentEndpoints) || typeof record.truncated !== 'boolean') throw ConsoleAPIError.invalidResponse()
  for (const counts of [record.installed, record.current]) {
    if (!Array.isArray(counts)) throw ConsoleAPIError.invalidResponse()
    for (const entry of counts) {
      const count = exactResponseRecord(entry, ['version', 'endpointCount'])
      if (typeof count.version !== 'string' || !isPositiveCount(count.endpointCount)) throw ConsoleAPIError.invalidResponse()
    }
  }
}

function parseCommandPage(value: unknown): CommandPage {
	const record = responseRecord(value, ['items'], ['nextCursor'])
	if (!Array.isArray(record.items) || (record.nextCursor !== undefined && !isCanonicalUUID(record.nextCursor))) throw ConsoleAPIError.invalidResponse()
	const items = record.items.map(parseCommandInvocation)
	return record.nextCursor === undefined ? { items } : { items, nextCursor: record.nextCursor }
}

function parseCommandInvocation(value: unknown): CommandInvocationView {
	const record = responseRecord(value, ['id', 'subcommand', 'targetEndpointIds', 'results'], ['target', 'skippedTargets', 'leftOut', 'failures'])
	if (!isCanonicalUUID(record.id) || !isReadOnlyCommand(record.subcommand) || !Array.isArray(record.targetEndpointIds) || !record.targetEndpointIds.every(isCanonicalUUID) || !Array.isArray(record.results)) throw ConsoleAPIError.invalidResponse()
	let target: CommandInvocationView['target']
	if (record.target !== undefined) {
		const candidate = exactResponseRecord(record.target, ['kind', 'identity'])
		if (!isPackageKind(candidate.kind) || typeof candidate.identity !== 'string' || candidate.identity === '') throw ConsoleAPIError.invalidResponse()
		target = candidate as unknown as NonNullable<CommandInvocationView['target']>
	}
	const skippedTargets = parseSkippedTargets(record.skippedTargets)
	if (record.failures !== undefined && !Array.isArray(record.failures)) throw ConsoleAPIError.invalidResponse()
	const failures = record.failures?.map(parseCommandFailure)
	return { ...(failures === undefined ? {} : { failures }), id: record.id, subcommand: record.subcommand, targetEndpointIds: record.targetEndpointIds as string[], ...(skippedTargets === undefined ? {} : { skippedTargets }), ...(target === undefined ? {} : { target }), results: record.results.map(parseCommandResult), ...(record.leftOut === undefined ? {} : { leftOut: parseLeftOut(record.leftOut) }) }
}

function parseCommandFailure(value: unknown): CommandFailureView {
	const record = exactResponseRecord(value, ['endpointId', 'reason'])
	if (!isCanonicalUUID(record.endpointId) || typeof record.reason !== 'string' || record.reason === '') throw ConsoleAPIError.invalidResponse()
	return { endpointId: record.endpointId, reason: record.reason }
}

function parseCommandResult(value: unknown): CommandResultView {
	const record = responseRecord(value, ['endpointId', 'exitStatus', 'targetState', 'outputManifestDigest', 'truncated', 'completedAt'], ['outputSummary', 'output'])
	if (!isCanonicalUUID(record.endpointId) || !isCount(record.exitStatus) || (record.targetState !== 'succeeded' && record.targetState !== 'failed') || typeof record.outputManifestDigest !== 'string' || record.outputManifestDigest === '' || typeof record.truncated !== 'boolean' || !isTimestamp(record.completedAt) || !(record.output === undefined || typeof record.output === 'string')) throw ConsoleAPIError.invalidResponse()
	let outputSummary: CommandOutputSummary | undefined
	if (record.outputSummary !== undefined) {
		const summary = exactResponseRecord(record.outputSummary, ['schemaId', 'protocolVersion', 'stdoutCategories', 'stderrCategories', 'termination'])
		if (summary.schemaId !== 'urn:brewmdm:protocol:operation-output-summary:v1' || summary.protocolVersion !== 1 || !isStringArray(summary.stdoutCategories) || !isStringArray(summary.stderrCategories) || !isCommandTermination(summary.termination)) throw ConsoleAPIError.invalidResponse()
		outputSummary = summary as unknown as CommandOutputSummary
	}
	return { endpointId: record.endpointId, exitStatus: record.exitStatus, targetState: record.targetState, outputManifestDigest: record.outputManifestDigest, truncated: record.truncated, completedAt: record.completedAt, ...(outputSummary === undefined ? {} : { outputSummary }), ...(record.output === undefined ? {} : { output: record.output }) }
}

function parseObservedTapPage(value: unknown): ObservedTapPage {
	const record = exactResponseRecord(value, ['items', 'truncated'])
	if (!Array.isArray(record.items) || typeof record.truncated !== 'boolean') throw ConsoleAPIError.invalidResponse()
	return { items: record.items.map((candidate) => {
		const item = exactResponseRecord(candidate, ['name', 'devices', 'packages'])
		if (typeof item.name !== 'string' || item.name === '' || !isPositiveCount(item.devices) || !isPositiveCount(item.packages)) throw ConsoleAPIError.invalidResponse()
		return item as unknown as ObservedTap
	}), truncated: record.truncated }
}
function parseFleetPackageDetail(value: unknown, kind: PackageKind, identity: string): FleetPackageDetail {
	const record = exactResponseRecord(value, ['kind', 'identity', 'devices', 'truncated'])
	if (record.kind !== kind || record.identity !== identity || !Array.isArray(record.devices) || typeof record.truncated !== 'boolean') throw ConsoleAPIError.invalidResponse()
	return { kind, identity, truncated: record.truncated, devices: record.devices.map((candidate) => {
    const device = exactResponseRecord(candidate, ['deviceId', 'deviceName', 'installedVersions', 'outdated', 'currentVersion', 'installation', 'asOf'])
    if (!isUUID(device.deviceId) || typeof device.deviceName !== 'string' || device.deviceName === '' || !isStringArray(device.installedVersions) || device.installedVersions.length === 0 || typeof device.outdated !== 'boolean' || !isNullableString(device.currentVersion) || (device.installation !== 'explicit' && device.installation !== 'transitive') || !isUTCTimestamp(device.asOf)) throw ConsoleAPIError.invalidResponse()
    return device as unknown as FleetPackageDevice
  }) }
}
function parseLicenseRollupPage(value: unknown): LicenseRollupPage {
	const record = exactResponseRecord(value, ['items'])
	if (!Array.isArray(record.items)) throw ConsoleAPIError.invalidResponse()
	return { items: record.items.map((item) => { const row = exactResponseRecord(item, ['license', 'devices', 'formulae']); if (!isNullableString(row.license) || !isPositiveCount(row.devices) || !isPositiveCount(row.formulae)) throw ConsoleAPIError.invalidResponse(); return row as unknown as LicenseRollup }) }
}

function parseInvalidDeclarations(value: unknown, offset: number): InvalidDeclarationPage {
  const page = exactResponseRecord(value, ['total', 'items'])
  if (!isCount(page.total) || !Array.isArray(page.items) || page.items.length > Math.max(0, page.total - offset) ||
    (offset < page.total && page.items.length === 0)) throw ConsoleAPIError.invalidResponse()
  for (const value of page.items) {
    const item = responseRecord(value, ['enrolmentId', 'device', 'name', 'class', 'identifier', 'observedAt'], ['focusKey'])
    if ('focusKey' in item && !isDeclarationFocusKey(item.focusKey)) throw ConsoleAPIError.invalidResponse()
    if (!isCanonicalUUID(item.enrolmentId) || !isDeclarationObservedAt(item.observedAt) ||
      typeof item.device !== 'string' || !item.device || typeof item.name !== 'string' || !item.name ||
      typeof item.class !== 'string' || !['configuration', 'activation', 'asset', 'management'].includes(item.class) ||
      !isDeclarationIdentifier(item.identifier)) throw ConsoleAPIError.invalidResponse()
  }
  return page as unknown as InvalidDeclarationPage
}

function parseFleetDashboard(value: unknown): FleetDashboard {
	const record = responseRecord(value, ['liveness'], ['outdatedPackages', 'agentReleaseMismatch', 'policyDeviation', 'operations', 'mdmPushExpiry', 'mdmDeclarations', 'dailyHistory'])
	const result: {
		dailyHistory?: FleetTrendRead
		outdatedPackages?: FleetDashboard['outdatedPackages']
		agentReleaseMismatch?: DashboardCount
		liveness?: FleetDashboard['liveness']
		policyDeviation?: FleetDashboard['policyDeviation']
		operations?: FleetDashboard['operations']
		mdmPushExpiry?: FleetDashboard['mdmPushExpiry']
		mdmDeclarations?: FleetDashboard['mdmDeclarations']
	} = {}
	if (record.dailyHistory !== undefined) result.dailyHistory = parseFleetTrendRead(record.dailyHistory, ['liveness', 'vulnerabilities'])
	if (record.outdatedPackages !== undefined) {
		const tile = exactResponseRecord(record.outdatedPackages, ['count', 'observedAt', 'packages'])
		if (!isCount(tile.count) || !isNullableUTCTimestamp(tile.observedAt) || !Array.isArray(tile.packages)) throw ConsoleAPIError.invalidResponse()
		result.outdatedPackages = { count: tile.count, observedAt: tile.observedAt, packages: tile.packages.map((candidate) => {
			const item = exactResponseRecord(candidate, ['kind', 'identity', 'deviceCount'])
			if (!isPackageKind(item.kind) || typeof item.identity !== 'string' || item.identity === '' || !isPositiveCount(item.deviceCount)) throw ConsoleAPIError.invalidResponse()
			return item as unknown as DashboardPackage
		}) }
	}
	if (record.agentReleaseMismatch !== undefined) result.agentReleaseMismatch = parseDashboardCount(record.agentReleaseMismatch)
	if (record.policyDeviation !== undefined) {
		const tile = responseRecord(record.policyDeviation, ['count', 'observedAt'], ['byManagement', 'stalePosture', 'unknownPosture', 'devices'])
		if (!isCount(tile.count) || !isNullableUTCTimestamp(tile.observedAt) ||
			(tile.stalePosture !== undefined && !isCount(tile.stalePosture)) ||
			(tile.unknownPosture !== undefined && !isCount(tile.unknownPosture))) throw ConsoleAPIError.invalidResponse()
		if (tile.byManagement !== undefined) validateDashboardManagementCounts(tile.byManagement, tile.count)
		if (tile.devices !== undefined) {
			if (!Array.isArray(tile.devices) || tile.devices.length > tile.count) throw ConsoleAPIError.invalidResponse()
			for (const device of tile.devices) validateDashboardPolicyDevice(device)
		}
		result.policyDeviation = tile as unknown as NonNullable<FleetDashboard['policyDeviation']>
	}
	if (record.liveness !== undefined) {
		const tile = responseRecord(record.liveness, ['current', 'stale', 'neverSeen', 'retired', 'observedAt'], ['currentByManagement', 'staleByManagement', 'linuxOnly'])
		if (tile.linuxOnly !== undefined && typeof tile.linuxOnly !== 'boolean') throw ConsoleAPIError.invalidResponse()
		if (!isCount(tile.current) || !isCount(tile.stale) || !(tile.neverSeen === null || isCount(tile.neverSeen)) || !isCount(tile.retired) || !isNullableUTCTimestamp(tile.observedAt)) throw ConsoleAPIError.invalidResponse()
		if (tile.currentByManagement !== undefined) validateDashboardManagementCounts(tile.currentByManagement, tile.current)
		if (tile.staleByManagement !== undefined) validateDashboardManagementCounts(tile.staleByManagement, tile.stale)
		result.liveness = tile as unknown as NonNullable<FleetDashboard['liveness']>
	}
	if (record.operations !== undefined) {
		const tile = responseRecord(record.operations, ['running', 'queued', 'recentlyFailed', 'observedAt'], ['latestFailure', 'completedFailures'])
		if (!isCount(tile.running) || !isCount(tile.queued) || !isCount(tile.recentlyFailed) || !isNullableUTCTimestamp(tile.observedAt)) throw ConsoleAPIError.invalidResponse()
		if (tile.completedFailures !== undefined) {
			const completed = exactResponseRecord(tile.completedFailures, ['count', 'observedAt'])
			if (!isCount(completed.count) || !isUTCTimestamp(completed.observedAt)) throw ConsoleAPIError.invalidResponse()
		}
		if (tile.latestFailure !== undefined) {
			const failure = exactResponseRecord(tile.latestFailure, ['operationId', 'observedAt'])
			if (tile.recentlyFailed === 0 || !(failure.operationId === null || isCanonicalUUID(failure.operationId)) || !isUTCTimestamp(failure.observedAt)) throw ConsoleAPIError.invalidResponse()
		}
		result.operations = tile as unknown as NonNullable<FleetDashboard['operations']>
	}
	if (record.mdmPushExpiry !== undefined) {
		const tile = exactResponseRecord(record.mdmPushExpiry, ['expiresAt', 'observedAt'])
		if (!isUTCTimestamp(tile.expiresAt) || !isUTCTimestamp(tile.observedAt)) throw ConsoleAPIError.invalidResponse()
		result.mdmPushExpiry = tile as unknown as NonNullable<FleetDashboard['mdmPushExpiry']>
	}
	if (record.mdmDeclarations !== undefined) {
		const tile = responseRecord(record.mdmDeclarations, ['invalid', 'observedAt', 'firstIdentifier'], ['firstInvalid', 'firstName'])
		if (tile.firstName !== undefined && (typeof tile.firstName !== 'string' || !tile.firstName)) throw ConsoleAPIError.invalidResponse()
		if (!isCount(tile.invalid) || !isUTCTimestamp(tile.observedAt) || !(tile.firstIdentifier === null || isDeclarationIdentifier(tile.firstIdentifier))) throw ConsoleAPIError.invalidResponse()
		if (Object.hasOwn(tile, 'firstInvalid')) {
			const evidence = exactResponseRecord(tile.firstInvalid, ['enrolmentId', 'observedAt', 'focusKey'])
			if (tile.invalid === 0 || tile.firstIdentifier === null || !isCanonicalUUID(evidence.enrolmentId) || !isDeclarationObservedAt(evidence.observedAt) || !isDeclarationFocusKey(evidence.focusKey)) throw ConsoleAPIError.invalidResponse()
		}
		result.mdmDeclarations = tile as unknown as NonNullable<FleetDashboard['mdmDeclarations']>
	}
	return result
}

function validateDashboardManagementCounts(value: unknown, total: number): void {
	const record = exactResponseRecord(value, ['agentOnly', 'mdmOnly', 'dualChannel'])
	if (!isCount(record.agentOnly) || !isCount(record.mdmOnly) || !isCount(record.dualChannel) ||
		record.agentOnly + record.mdmOnly + record.dualChannel !== total) throw ConsoleAPIError.invalidResponse()
}

function validateDashboardPolicyDevice(value: unknown): void {
	const device = exactResponseRecord(value, ['id', 'name', 'source', 'homebrew', 'mdm', 'observedAt'])
	if (!isCanonicalUUID(device.id) || typeof device.name !== 'string' || device.name === '' ||
		(device.source !== 'agent' && device.source !== 'enrolment') || typeof device.homebrew !== 'boolean' || typeof device.mdm !== 'boolean' ||
		(!device.homebrew && !device.mdm) || (device.source === 'enrolment' && device.homebrew) || !isUTCTimestamp(device.observedAt)) throw ConsoleAPIError.invalidResponse()
}

function parseDashboardCount(value: unknown): DashboardCount {
	const record = exactResponseRecord(value, ['count', 'observedAt'])
	if (!isCount(record.count) || !isNullableUTCTimestamp(record.observedAt)) throw ConsoleAPIError.invalidResponse()
	return record as unknown as DashboardCount
}

function parseComplianceHistoryItem(value: unknown): HomebrewComplianceHistoryItem {
  const record = responseRecord(value, ['executionId', 'operation', 'targetKind', 'targetIdentity', 'effectiveRevision', 'outcome', 'status', 'acceptedAt'], ['clearance'])
  if (!isUUID(record.executionId) || (record.operation !== 'install' && record.operation !== 'upgrade' && record.operation !== 'uninstall') || !isPackageKind(record.targetKind) ||
      typeof record.targetIdentity !== 'string' || !isPositiveCount(record.effectiveRevision) || !isContainmentOutcome(record.outcome) ||
      (record.status !== 'compliant' && record.status !== 'non-compliant') || !isTimestamp(record.acceptedAt)) throw ConsoleAPIError.invalidResponse()
  if (Object.hasOwn(record, 'clearance')) {
    const clearance = exactResponseRecord(record.clearance, ['actorUserId', 'clearedAt', 'reason'])
    if (!isUUID(clearance.actorUserId) || !isTimestamp(clearance.clearedAt) ||
        typeof clearance.reason !== 'string' || clearance.reason.length === 0 ||
        (record.outcome !== 'containment-breach' && record.outcome !== 'containment-unknown')) throw ConsoleAPIError.invalidResponse()
  }
  return record as unknown as HomebrewComplianceHistoryItem
}

const packageAdoptionStates: readonly unknown[] = ['absent', 'adopted', 'platform-installed', 'conflict']
const packageAdoptionConflicts: readonly unknown[] = ['wrong-tap', 'mixed-tap', 'tap-unverifiable', 'out-of-window', 'version-unverifiable']

function parsePackageAdoptionItem(value: unknown): PackageAdoptionItem {
  const record = exactResponseRecord(value, ['kind', 'identity', 'state', 'conflict', 'minimumVersion', 'observedVersions', 'observedTaps', 'installExecutionId', 'effectiveRevision', 'decidedAt', 'confirmedAt', 'stale'])
  const conflicted = record.state === 'conflict'
  if (!isPackageKind(record.kind) || typeof record.identity !== 'string' || !packageAdoptionStates.includes(record.state) ||
      (conflicted ? !packageAdoptionConflicts.includes(record.conflict) : record.conflict !== null) ||
      !isNullableString(record.minimumVersion) || !isStringArray(record.observedVersions) || !isStringArray(record.observedTaps) ||
      (record.installExecutionId !== null && !isUUID(record.installExecutionId)) ||
      (record.state === 'adopted' && record.installExecutionId !== null) ||
      !isPositiveCount(record.effectiveRevision) || !isTimestamp(record.decidedAt) || !isTimestamp(record.confirmedAt) ||
      typeof record.stale !== 'boolean') throw ConsoleAPIError.invalidResponse()
  return record as unknown as PackageAdoptionItem
}

function parsePackageAdoptionPage(value: unknown): PackageAdoptionPage {
  const record = exactResponseRecord(value, ['deviceId', 'items'])
  if (!isUUID(record.deviceId) || !Array.isArray(record.items)) throw ConsoleAPIError.invalidResponse()
  return { deviceId: record.deviceId, items: record.items.map(parsePackageAdoptionItem) }
}

function bindPackageAdoptionPage(value: unknown, deviceId: string): PackageAdoptionPage {
  return bindDevicePage(parsePackageAdoptionPage(value), deviceId)
}

function parseTimelineItem(value: unknown): DeviceTimelineItem {
  const record = exactResponseRecord(value, ['kind', 'occurredAt'])
  if ((record.kind !== 'enrollment' && record.kind !== 'check-in') || !isTimestamp(record.occurredAt)) throw ConsoleAPIError.invalidResponse()
  return record as unknown as DeviceTimelineItem
}

// This type-only inventory binds the route-level registry to the parser
// declarations themselves. Renaming or removing a parser therefore fails the
// TypeScript gate instead of leaving a plausible but stale string behind.
export interface OwnerApiOperationResponseParserDeclarations {
 readonly parseADEPage: typeof parseADEPage
 readonly parseADEDetail: typeof parseADEDetail
 readonly parseAppsCatalogueRead: typeof parseAppsCatalogueRead
 readonly parseMDMEnrolmentReturnApproval: typeof parseMDMEnrolmentReturnApproval
 readonly parseMDMEnrolmentRebindRefusals: typeof parseMDMEnrolmentRebindRefusals
 readonly parseMDMFleetEnrolments: typeof parseMDMFleetEnrolments
 readonly parseMDMFleetEnrolmentDetail: typeof parseMDMFleetEnrolmentDetail
 readonly parseMDMFleetEnrolmentEligibility: typeof parseMDMFleetEnrolmentEligibility
  readonly parseCommandPage: typeof parseCommandPage
  readonly parseCommandInvocation: typeof parseCommandInvocation
  readonly parseDeviceList: typeof parseDeviceList
  readonly bindDeviceSummary: typeof bindDeviceSummary
  readonly parseDeviceFacts: typeof parseDeviceFacts
  readonly parseMDMDeviceRead: typeof parseMDMDeviceRead
  readonly parseMDMConfiguration: typeof parseMDMConfiguration
  readonly parseMDMSecurityBaselineRead: typeof parseMDMSecurityBaselineRead
  readonly isMDMDeclarative: typeof isMDMDeclarative
  readonly isMDMDeclarativeChannel: typeof isMDMDeclarativeChannel
  readonly isMDMTypedDeviceFacts: typeof isMDMTypedDeviceFacts
  readonly isMDMTypedRecord: typeof isMDMTypedRecord
  readonly isMDMDeclarationState: typeof isMDMDeclarationState
  readonly parseMDMLinkSuggestions: typeof parseMDMLinkSuggestions
  readonly isMDMCorrelation: typeof isMDMCorrelation
  readonly parseMDMUncorrelatedEnrolments: typeof parseMDMUncorrelatedEnrolments
  readonly parseDeviceRetirementResult: typeof parseDeviceRetirementResult
  readonly bindHomebrewInventory: typeof bindHomebrewInventory
  readonly bindHomebrewCompliance: typeof bindHomebrewCompliance
  readonly parseDiagnosticsConfiguration: typeof parseDiagnosticsConfiguration
  readonly parseDiagnosticsOverridePage: typeof parseDiagnosticsOverridePage
  readonly parseHomebrewInventoryHistory: typeof parseHomebrewInventoryHistory
  readonly bindHomebrewInventoryHistoryDiff: typeof bindHomebrewInventoryHistoryDiff
  readonly bindPackageCurrentDevicePage: typeof bindPackageCurrentDevicePage
  readonly bindPackageHistoryEventPage: typeof bindPackageHistoryEventPage
  readonly parseFleetPackagePage: typeof parseFleetPackagePage
  readonly parseFleetPackageDetail: typeof parseFleetPackageDetail
  readonly parseObservedTapPage: typeof parseObservedTapPage
  readonly parseLicenseRollupPage: typeof parseLicenseRollupPage
  readonly parseInvalidDeclarations: typeof parseInvalidDeclarations
  readonly parseFleetDashboard: typeof parseFleetDashboard
  readonly parseHomebrewComplianceHistory: typeof parseHomebrewComplianceHistory
  readonly parseDeviceTimeline: typeof parseDeviceTimeline
  readonly bindPackageAdoptionPage: typeof bindPackageAdoptionPage
  readonly parsePolicyView: typeof parsePolicyView
  readonly parseOIDCConnectionView: typeof parseOIDCConnectionView
  readonly parseAdmissionQuotaView: typeof parseAdmissionQuotaView
  readonly parseRetentionPolicyView: typeof parseRetentionPolicyView
  readonly parseRetentionPreview: typeof parseRetentionPreview
  readonly parseMaintenanceHealthView: typeof parseMaintenanceHealthView
  readonly parseRetentionPolicyUpdateResult: typeof parseRetentionPolicyUpdateResult
}

// The payload a group assignment reaches: a standing group assignment by its
// layer assignment id, or a cohort publish's declaration or stored profile by
// its source id with the included and excluded groups.
export type MDMGroupSettingOverlapsQuery =
  | { readonly layerAssignmentId: string }
  | {
      readonly kind: 'declaration' | 'profile'
      readonly sourceId: string
      readonly include: readonly string[]
      readonly exclude: readonly string[]
    }

export type OwnerApiOperationResponseParserName =
  keyof OwnerApiOperationResponseParserDeclarations

function exactResponseRecord(value: unknown, fields: readonly string[]): Record<string, unknown> {
	return responseRecord(value, fields, [])
}

function responseRecord(value: unknown, required: readonly string[], optional: readonly string[]): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  const allowed = new Set([...required, ...optional])
	const unexpectedFields = Object.keys(record).filter((field) => !allowed.has(field))
	if (unexpectedFields.length > 0) {
		console.error(`Owner API response contains unexpected field(s): ${unexpectedFields.join(', ')}`)
		throw ConsoleAPIError.invalidResponse()
	}
	if (required.some((field) => !(field in record))) throw ConsoleAPIError.invalidResponse()
  return record
}

function isUUID(value: unknown): value is string { return typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value) }
function isCanonicalUUID(value: unknown): value is string { return typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value) }
function isTimestamp(value: unknown): value is string { return typeof value === 'string' && !Number.isNaN(Date.parse(value)) }
function isNullableTimestamp(value: unknown): value is string | null { return value === null || isTimestamp(value) }
function isUTCTimestamp(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(value)) return false
  const parsed = new Date(value)
  return !Number.isNaN(parsed.valueOf()) && parsed.toISOString().slice(0, 19) === value.slice(0, 19)
}
function isNullableUTCTimestamp(value: unknown): value is string | null { return value === null || isUTCTimestamp(value) }
function isNullableString(value: unknown): value is string | null { return value === null || typeof value === 'string' }
function isNullableBoolean(value: unknown): value is boolean | null { return value === null || typeof value === 'boolean' }
function isNullableCount(value: unknown): value is number | null { return value === null || isCount(value) }
function isStringArray(value: unknown): value is readonly string[] { return Array.isArray(value) && value.every((item) => typeof item === 'string') }
function isCount(value: unknown): value is number { return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 }
function isPositiveCount(value: unknown): value is number { return isCount(value) && value > 0 }
function isDeviceSourceVersions(value: unknown): value is DeviceSourceVersions {
	const record = responseRecord(value, ['agentVersion', 'homebrewVersion', 'workbrewVersion'], [])
	return typeof record.agentVersion === 'string' && record.agentVersion !== '' && typeof record.homebrewVersion === 'string' && record.homebrewVersion !== '' && isNullableString(record.workbrewVersion)
}
function isHTTPSURL(value: unknown): value is string {
	if (typeof value !== 'string') return false
	try {
		const parsed = new URL(value)
		return parsed.protocol === 'https:' && parsed.username === '' && parsed.password === ''
	} catch {
		return false
	}
}
function isAdmissionQuotaSurface(value: unknown): value is AdmissionQuotaSurface { return value === 'oidc-authorization' }
function isAdmissionQuotaState(value: unknown): value is AdmissionQuotaState { return value === 'available' || value === 'cooldown' || value === 'limited' || value === 'unavailable' }
function isPackageKind(value: unknown): value is PackageKind { return value === 'formula' || value === 'cask' }
function isReadOnlyCommand(value: unknown): value is ReadOnlyCommand { return value === 'config' || value === 'doctor' || value === 'info' || value === 'leaves' || value === 'list' || value === 'outdated' || value === 'search' || value === 'services' || value === 'deps' || value === 'uses' }
function isCommandTermination(value: unknown): value is CommandOutputSummary['termination'] { return value === 'succeeded' || value === 'exited-nonzero' || value === 'terminated' || value === 'timed-out' || value === 'cancelled' || value === 'io-failed' }
function isChangeKind(value: unknown): value is HomebrewInventoryPackageChange['changeKind'] { return value === 'added' || value === 'removed' || value === 'changed' }
function isComplianceStatus(value: unknown): value is HomebrewComplianceStatus { return value === 'not-evaluated' || value === 'compliant' || value === 'non-compliant' }
function hasValidVersionDetail(before: unknown, after: unknown, beforeCount: unknown, afterCount: unknown, complete: unknown): boolean {
  return isStringArray(before) && isStringArray(after) && isCount(beforeCount) && isCount(afterCount) && typeof complete === 'boolean' &&
    (complete ? beforeCount === before.length && afterCount === after.length : beforeCount >= before.length && afterCount >= after.length)
}
function isContainmentOutcome(value: unknown): value is HomebrewContainmentOutcome { return value === 'policy-unavailable-or-corrupt' || value === 'target-denied' || value === 'prediction-unavailable-or-ambiguous' || value === 'predicted-member-denied' || value === 'pre-state-changed' || value === 'executed-contained' || value === 'executed-with-admitted-divergence' || value === 'execution-failed-contained' || value === 'containment-breach' || value === 'containment-unknown' }
const maintenanceDomains = ['external_device_metadata', 'invitation', 'quota', 'retention', 'transient'] as const
function isMaintenanceDomain(value: unknown): value is MaintenanceDomain { return value === 'ade_device_sync' || maintenanceDomains.some((domain) => domain === value) }
function isMaintenanceReceiptState(value: unknown): value is MaintenanceReceiptState { return value === 'absent' || value === 'recorded' }
function isMaintenanceCursorState(value: unknown): value is MaintenanceCursorState { return value === 'uninitialized' || value === 'scheduled' || value === 'run-attached' }
function isMaintenanceLeaseState(value: unknown): value is MaintenanceLeaseState { return value === 'none' || value === 'active' || value === 'expired' }
function isMaintenanceDueState(value: unknown): value is MaintenanceDueState { return value === 'unknown' || value === 'not-configured' || value === 'scheduled' || value === 'due' || value === 'overdue' }
function isMaintenanceLastErrorClass(value: unknown): value is MaintenanceLastErrorClass { return value === 'none' || value === 'task-failed' || value === 'run-interrupted' || value === 'lease-renewal-failed' || value === 'schedule-invalid' || value === 'storage-unavailable' }
function isMaintenanceBacklogState(value: unknown): value is MaintenanceBacklogState { return value === 'unknown' || value === 'not-indicated' || value === 'possible' }
