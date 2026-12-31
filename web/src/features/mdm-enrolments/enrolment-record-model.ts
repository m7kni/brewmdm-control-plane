import { createElement, Fragment, type ReactNode } from 'react'
import { Link } from 'react-router'
import type {
  MDMActivationLockAtEnrolment,
  MDMFleetEnrolmentDetail,
  MDMTimeZoneAtEnrolment,
} from '../../admin-api'
import { Badge, Timestamp, type FactListItem } from '../../components'
import { consoleHref } from '../../lib/console-links'
import {
  createDeviceRecordModel,
  type DeviceRecordModel,
} from '../device-record/device-record-model'
import type { DeviceRecordTabId } from '../device-record/device-record-tabs'
import {
  deviceListPlatformLabels,
  mdmEnrolmentName,
  mdmPlatform,
} from '../fleet/all-devices-model'
import {
  EnrolmentAPNSOutcome,
  apnsContactLabel,
  apnsContactText,
  apnsOutcomeLabel,
} from './EnrolmentAPNSObservation'
import { ChannelHoldDescription } from './EnrolmentChannelHold'

/** One block of the enrolment record, and the tab that holds it. */
export type EnrolmentRecordSectionId =
  | 'ownership'
  | 'details'
  | 'setup-progress'
  | 'groups'
  | 'reported-location'
  | 'lifecycle'
  | 'mdm-inventory'
  | 'installed-applications'
  | 'app-installs'
  | 'app-auto-patch'
  | 'self-service-requests'
  | 'certificates'
  | 'device-facts'
  | 'effective-configuration'
  | 'declarative-management'
  | 'profile-delivery'
  | 'beta-policy'
  | 'activation-lock'
  | 'recovery-lock'
  | 'local-admin'
  | 'filevault-recovery-key'
  | 'profile-deliveries'
  | 'package-delivery'
  | 'posture'
  | 'ade-observations'
  | 'enrolment-history'
  | 'mdm-command-history'

export interface EnrolmentRecordSection {
  readonly id: EnrolmentRecordSectionId
  readonly tab: DeviceRecordTabId
}

/**
 * The named groups of the secondary tabs that hold unrelated sections. A tab
 * without an entry is short enough to read as one list.
 */
export const enrolmentRecordGroups: Partial<
  Record<
    DeviceRecordTabId,
    readonly {
      readonly id: string
      readonly title: string
      readonly sections: readonly EnrolmentRecordSectionId[]
    }[]
  >
> = {
  configuration: [
    {
      id: 'assignments',
      title: 'Assignments',
      sections: ['profile-delivery', 'profile-deliveries'],
    },
    {
      id: 'effective-settings',
      title: 'Effective settings',
      sections: ['effective-configuration'],
    },
    {
      id: 'declarations',
      title: 'Declarations',
      sections: ['declarative-management'],
    },
    {
      id: 'reported-facts',
      title: 'Reported facts',
      sections: ['device-facts'],
    },
    {
      id: 'packages',
      title: 'Mac packages',
      sections: ['package-delivery', 'beta-policy'],
    },
    {
      id: 'recovery',
      title: 'Locks and recovery',
      sections: [
        'activation-lock',
        'recovery-lock',
        'local-admin',
        'filevault-recovery-key',
      ],
    },
  ],
  activity: [
    {
      id: 'commands',
      title: 'Command history',
      sections: ['mdm-command-history'],
    },
    {
      id: 'records',
      title: 'Enrolment records',
      sections: ['enrolment-history', 'ade-observations'],
    },
  ],
}

/**
 * The sections this enrolment shows, in render order. User Enrollment
 * withholds device-only sections, and Mac-only sections need a Mac.
 * Software can explain what is unavailable even without an app report.
 */
export function enrolmentRecordSections(
  detail: Pick<
    MDMFleetEnrolmentDetail,
    'personallyOwned' | 'enrolment' | 'lostMode'
  >,
): readonly EnrolmentRecordSection[] {
  const owned = detail.personallyOwned
  const macos = detail.enrolment.platform === 'macos'
  const sections: Array<EnrolmentRecordSection | false> = [
    owned && { id: 'ownership', tab: 'overview' },
    { id: 'details', tab: 'overview' },
    !owned && macos && { id: 'setup-progress', tab: 'overview' },
    { id: 'groups', tab: 'overview' },
    detail.lostMode !== null && { id: 'reported-location', tab: 'overview' },
    { id: 'lifecycle', tab: 'overview' },
    !owned && { id: 'mdm-inventory', tab: 'inventory' },
    { id: 'installed-applications', tab: 'software' },
    // On a personal iPhone or iPad the management app can be installed.
    (!owned || detail.enrolment.platform === 'ios') && {
      id: 'app-installs',
      tab: 'software',
    },
    !owned &&
      macos &&
      detail.enrolment.enrolmentType === 'device' &&
      detail.enrolment.state === 'active' && {
        id: 'app-auto-patch',
        tab: 'software',
      },
    !owned && macos && { id: 'self-service-requests', tab: 'software' },
    { id: 'certificates', tab: 'inventory' },
    { id: 'device-facts', tab: 'inventory' },
    { id: 'device-facts', tab: 'configuration' },
    { id: 'effective-configuration', tab: 'configuration' },
    detail.enrolment.state === 'active' && {
      id: 'declarative-management',
      tab: 'configuration',
    },
    detail.enrolment.state === 'active' && {
      id: 'profile-delivery',
      tab: 'configuration',
    },
    !owned && { id: 'profile-deliveries', tab: 'configuration' },
    !owned &&
      (macos || detail.enrolment.platform === 'ios') &&
      detail.enrolment.state === 'active' &&
      detail.enrolment.serialNumber !== null && {
        id: 'beta-policy',
        tab: 'configuration',
      },
    !owned && macos && { id: 'package-delivery', tab: 'configuration' },
    !owned && { id: 'activation-lock', tab: 'configuration' },
    !owned && macos && { id: 'recovery-lock', tab: 'configuration' },
    !owned && macos && { id: 'local-admin', tab: 'configuration' },
    !owned && macos && { id: 'filevault-recovery-key', tab: 'configuration' },
    { id: 'posture', tab: 'compliance' },
    { id: 'mdm-command-history', tab: 'activity' },
    { id: 'enrolment-history', tab: 'activity' },
    { id: 'ade-observations', tab: 'activity' },
  ]
  return sections.filter((section) => section !== false)
}

function correlationText(
  correlation: MDMFleetEnrolmentDetail['enrolment']['correlation'],
): string {
  if (correlation === 'high') return 'Suggested link'
  return correlation === 'pending' ? 'Pending / unknown' : correlation
}

const typedOSVersion = 'device.operating-system.version'
const typedOSBuild = 'device.operating-system.build-version'

// The reported typed fact for one status item, or null when none is usable.
export function reportedTypedFact(
  detail: Pick<MDMFleetEnrolmentDetail, 'deviceFacts'>,
  statusItem: string,
): { readonly value: string; readonly observedAt: string } | null {
  const item = detail.deviceFacts.items.find(
    (candidate) => candidate.statusItem === statusItem,
  )
  if (
    item === undefined ||
    item.state !== 'reported' ||
    typeof item.value !== 'string' ||
    item.value === '' ||
    item.observedAt === null
  )
    return null
  return { value: item.value, observedAt: item.observedAt }
}

// Inventory evidence only comes from acknowledged device replies.
function reportedInventoryText(
  detail: Pick<MDMFleetEnrolmentDetail, 'inventory'>,
  name: 'OSVersion' | 'DeviceName' | 'ModelName',
): { readonly value: string; readonly observedAt: string } | null {
  if (detail.inventory.status !== 'observed') return null
  const item = detail.inventory.items.find(
    (candidate) => candidate.name === name,
  )
  if (
    item === undefined ||
    item.state !== 'reported' ||
    typeof item.value !== 'string' ||
    item.value.trim() === ''
  )
    return null
  return { value: item.value.trim(), observedAt: item.observedAt }
}

function observation(
  value: string,
  source: string,
  observedAt: string | null,
): ReactNode {
  return createElement(
    Fragment,
    null,
    value,
    ` (${source}`,
    observedAt === null ? null : ', observed ',
    observedAt === null
      ? null
      : createElement(Timestamp, {
          value: { kind: 'rfc3339', value: observedAt },
        }),
    ')',
  )
}

// The OS version the strip shows: the newer, by observation time, of the typed
// device status fact and the MDM inventory OSVersion answer (a DeviceInformation
// reply can land before the next DDM report after an upgrade). A tie keeps the
// typed fact. Each says where it is from and when it was observed. Only when
// neither is usable does the enrolment's own version, which carries no
// observation time, show.
function osVersionFact(detail: MDMFleetEnrolmentDetail): ReactNode {
  const typed = reportedTypedFact(detail, typedOSVersion)
  const inventory = reportedInventoryText(detail, 'OSVersion')
  if (
    inventory !== null &&
    (typed === null ||
      Date.parse(inventory.observedAt) > Date.parse(typed.observedAt))
  )
    return observation(inventory.value, 'MDM inventory', inventory.observedAt)
  if (typed !== null)
    return observation(typed.value, 'device status', typed.observedAt)
  return detail.enrolment.osVersion === null
    ? 'Not reported'
    : observation(
        detail.enrolment.osVersion,
        'enrolment record, time not reported',
        null,
      )
}

// The MDM inventory answers that a later typed device fact replaces. Returns
// the typed fact that is authoritative for an inventory item, or null.
export function supersedingTypedFact(
  detail: Pick<MDMFleetEnrolmentDetail, 'deviceFacts'>,
  inventoryName: string,
  inventoryObservedAt: string,
): { readonly value: string; readonly observedAt: string } | null {
  const statusItem =
    inventoryName === 'OSVersion'
      ? typedOSVersion
      : inventoryName === 'BuildVersion'
        ? typedOSBuild
        : null
  if (statusItem === null) return null
  const typed = reportedTypedFact(detail, statusItem)
  if (typed === null) return null
  return Date.parse(typed.observedAt) > Date.parse(inventoryObservedAt)
    ? typed
    : null
}

function lastContact(detail: MDMFleetEnrolmentDetail): ReactNode {
  const { enrolmentType } = detail.enrolment
  const user =
    enrolmentType === 'user' ||
    enrolmentType === 'shared-ipad' ||
    enrolmentType === 'user-enrollment'
  return createElement(
    Fragment,
    null,
    user ? 'MDM user channel contact: ' : 'MDM device channel contact: ',
    createElement(Timestamp, {
      value: { kind: 'rfc3339', value: detail.enrolment.lastSeenAt },
    }),
  )
}

function inventoryEvidence(detail: MDMFleetEnrolmentDetail): ReactNode {
  const { status, items } = detail.inventory
  if (status === 'unavailable') return 'Observation unavailable'
  if (items.length === 0) return 'No inventory values reported'
  const invalid = items.some((item) => item.state === 'invalid')
  const reported = items.some((item) => item.state === 'reported')
  const latest = items.reduce<string | null>(
    (time, item) =>
      time === null || Date.parse(item.observedAt) > Date.parse(time)
        ? item.observedAt
        : time,
    null,
  )
  return observation(
    invalid
      ? reported
        ? 'Partial report'
        : 'Report could not be read'
      : 'Values reported',
    'device information, latest item',
    latest,
  )
}

function applicationEvidence(
  {
    status,
    observedAt,
    observedCount,
  }: NonNullable<MDMFleetEnrolmentDetail['installedApplications']>,
  personallyOwned: boolean,
): ReactNode {
  if (status === 'unavailable') return 'Observation unavailable'
  const scope = personallyOwned ? 'managed ' : ''
  const entries = observedCount === 1 ? 'entry' : 'entries'
  const value =
    status === 'invalid'
      ? 'Report could not be read'
      : observedCount === 0
        ? personallyOwned
          ? 'No managed applications reported'
          : 'Reported empty list'
        : `${observedCount} ${scope}application ${entries} reported`
  return observation(value, 'installed applications', observedAt)
}

const identityRenewalLabels = {
  current: 'Current',
  due: 'Renewal due',
  pending: 'Renewal pending',
  failed: 'Renewal failed',
  expired: 'Expired',
  unavailable: 'Automatic replacement unavailable',
} satisfies Record<
  NonNullable<MDMFleetEnrolmentDetail['identity']>['state'],
  string
>

/** How a managed migration was let past Setup Assistant. */
export const migrationReleaseLabels = {
  held: 'Still held in Setup Assistant',
  ready: 'Complete',
  incomplete: 'Incomplete, the hold limit was reached',
} as const

/** What the enrolment setting did, never the device's current lock state. */
export const activationLockAtEnrolmentLabels = {
  pending: 'Not answered yet',
  enabled: 'Locked to the organisation',
  refused: 'Apple refused the lock',
  unknown: 'Apple gave no confirmed answer',
  unavailable: 'Not requested before release',
} satisfies Record<MDMActivationLockAtEnrolment, string>

/** What the device answered for the default time zone, never its zone now. */
export const timeZoneAtEnrolmentLabels = {
  pending: 'not answered yet',
  accepted: 'accepted by the device',
  refused: 'refused by the device',
  unknown: 'no confirmed answer',
} satisfies Record<MDMTimeZoneAtEnrolment['state'], string>

/**
 * The Overview tab's detail list: what the fact strip above the tabs does not
 * already show. A null value reads Not reported.
 */
export function enrolmentDetailItems(
  detail: MDMFleetEnrolmentDetail,
): readonly FactListItem[] {
  const { enrolment } = detail
  const platform = mdmPlatform(enrolment)
  const items: FactListItem[] = [
    { label: 'Enrolment ID', value: enrolment.enrolmentId },
    {
      label: 'Platform',
      value: platform === null ? 'Unknown' : deviceListPlatformLabels[platform],
    },
  ]
  if (detail.enrolledBy !== undefined) {
    items.push({
      label: 'Custodian',
      value: detail.enrolledBy.userName ?? detail.enrolledBy.subjectId,
    })
  }
  if (detail.managedMigration !== undefined)
    items.push(
      {
        label: 'Moved by managed migration',
        value: createElement(Timestamp, {
          value: { kind: 'rfc3339', value: detail.managedMigration.movedAt },
        }),
      },
      {
        label: 'Setup at release',
        value:
          migrationReleaseLabels[
            detail.managedMigration.releaseOutcome ?? 'held'
          ],
      },
    )
  if (detail.activationLockAtEnrolment !== undefined)
    items.push({
      label: 'Activation Lock at enrolment',
      value: activationLockAtEnrolmentLabels[detail.activationLockAtEnrolment],
    })
  if (detail.timeZoneAtEnrolment !== undefined) {
    const { timeZone, state, reason } = detail.timeZoneAtEnrolment
    items.push({
      label: 'Time zone at enrolment',
      value: `${timeZone}: ${reason ?? timeZoneAtEnrolmentLabels[state]}`,
    })
  }
  if (!detail.personallyOwned)
    items.push({
      label: 'Correlation',
      value: correlationText(enrolment.correlation),
    })
  items.push(
    {
      label: apnsOutcomeLabel,
      value: createElement(EnrolmentAPNSOutcome, { apns: enrolment.apns }),
    },
    { label: apnsContactLabel, value: apnsContactText(enrolment.apns) },
  )
  if (detail.managementApp !== undefined)
    items.push(
      {
        label: 'Management app version',
        value: detail.managementApp.appVersion ?? 'Not reported',
      },
      {
        label: 'Management app last call',
        value: createElement(Timestamp, {
          value: { kind: 'rfc3339', value: detail.managementApp.lastSeenAt },
        }),
      },
    )
  if (detail.channelHold !== null)
    items.push({
      label: 'Re-enrolment hold',
      value: createElement(ChannelHoldDescription, {
        hold: detail.channelHold,
      }),
    })
  if (detail.identity !== undefined) {
    items.push(
      {
        label: 'MDM identity expiry',
        value: createElement(Timestamp, {
          value: { kind: 'rfc3339', value: detail.identity.expiresAt },
        }),
      },
      {
        label: 'MDM identity renewal',
        value: identityRenewalLabels[detail.identity.state],
      },
    )
    const { issuer } = detail.identity
    if (issuer !== undefined)
      items.push({
        label: 'MDM identity issuer',
        value:
          issuer.kind === 'built-in'
            ? 'Built-in CA'
            : `External: ${issuer.name}`,
      })
  }
  return items
}

function subtitle(
  name: ReturnType<typeof reportedInventoryText>,
  hardware: ReactNode,
  enrolmentsListHref?: string,
): ReactNode {
  return createElement(
    Fragment,
    null,
    name === null
      ? 'MDM enrolment'
      : observation('Device name', 'MDM inventory', name.observedAt),
    hardware === null ? null : createElement(Fragment, null, ' · ', hardware),
    ' · ',
    createElement(Link, { to: consoleHref('fleet') }, 'All devices'),
    enrolmentsListHref === undefined
      ? null
      : createElement(
          Fragment,
          null,
          ' · ',
          createElement(
            Link,
            { to: enrolmentsListHref },
            'MDM-only enrolments',
          ),
        ),
  )
}

/** The enrolment's view model for the shared record frame. */
export function enrolmentRecordModel(
  detail: MDMFleetEnrolmentDetail,
  actions?: ReactNode,
  adeModel: {
    readonly value: string
    readonly snapshotAt: string
  } | null = null,
  enrolmentsListHref?: string,
): DeviceRecordModel {
  const { enrolment } = detail
  const name = detail.personallyOwned
    ? null
    : reportedInventoryText(detail, 'DeviceName')
  const reportedModel = detail.personallyOwned
    ? null
    : reportedTypedFact(detail, 'device.model.marketing-name')
  const inventoryModel = detail.personallyOwned
    ? null
    : reportedInventoryText(detail, 'ModelName')
  const hardware =
    adeModel !== null && !detail.personallyOwned
      ? observation(
          adeModel.value,
          'Automated Device Enrolment snapshot',
          adeModel.snapshotAt,
        )
      : reportedModel !== null
        ? observation(
            reportedModel.value,
            'device status',
            reportedModel.observedAt,
          )
        : inventoryModel !== null
          ? observation(
              inventoryModel.value,
              'device information',
              inventoryModel.observedAt,
            )
          : null
  const stateLabels = {
    active: 'Active',
    disabled: 'Disabled',
    'checked-out': 'Checked out',
    retired: 'Retired',
  } as const
  return createDeviceRecordModel({
    source: 'enrolment',
    id: enrolment.enrolmentId,
    title: name?.value ?? mdmEnrolmentName(enrolment),
    subtitle: subtitle(name, hardware, enrolmentsListHref),
    managementChannels: enrolment.ade ? ['mdm', 'ade'] : ['mdm'],
    // An iPad reports platform ios; the model family says which it is.
    platform: mdmPlatform(enrolment),
    facts: [
      ...(detail.intendedDeviceName === undefined
        ? []
        : [
            {
              id: 'observed-device-name',
              label: 'Observed device name',
              value:
                name === null
                  ? 'Not reported'
                  : observation(name.value, 'MDM inventory', name.observedAt),
              priority: 8,
            },
            {
              id: 'intended-device-name',
              label: 'Intended device name',
              value: observation(
                detail.intendedDeviceName,
                'ADE naming template',
                null,
              ),
              priority: 8,
            },
          ]),
      {
        id: 'state',
        label: 'Enrolment state',
        priority: 1,
        value: createElement(
          Badge,
          { tone: enrolment.state === 'active' ? 'success' : 'neutral' },
          stateLabels[enrolment.state],
        ),
      },
      {
        id: 'last-contact',
        label: 'MDM check-in',
        value: lastContact(detail),
        priority: 2,
      },
      {
        id: 'os-version',
        label: 'OS version',
        value: osVersionFact(detail),
        priority: 3,
      },
      ...(detail.personallyOwned
        ? []
        : [
            {
              id: 'inventory-evidence',
              label: 'MDM inventory evidence',
              value: inventoryEvidence(detail),
              priority: 4,
            },
          ]),
      {
        id: 'compliance-basis',
        label: 'MDM posture',
        value: 'Assessment in Compliance',
        priority: 4,
      },
      {
        id: 'configuration-basis',
        label: 'MDM policy state',
        value:
          detail.declarativeChannel === undefined
            ? 'No current declaration report'
            : detail.declarativeChannel.manifestWithheld
              ? 'Assignments withheld'
              : `${detail.declarativeChannel.assignedCount} declarations assigned`,
        priority: 5,
      },
      ...(detail.installedApplications === null
        ? []
        : [
            {
              id: 'applications-evidence',
              label: 'MDM application inventory',
              value: applicationEvidence(
                detail.installedApplications,
                detail.personallyOwned,
              ),
              priority: 5,
            },
          ]),
    ],
    identifiers:
      !detail.personallyOwned && enrolment.serialNumber
        ? [{ label: 'Serial number', value: enrolment.serialNumber }]
        : [],
    actions,
  })
}
