import type { ReactNode } from 'react'
import { Link, useLocation } from 'react-router'
import type { DeviceWorkspace, MDMFleetEnrolmentDetail } from '../../admin-api'
import { StatusWord, Timestamp } from '../../components'
import {
  createDeviceRecordModel,
  type DeviceRecordIdentifier,
  type DeviceRecordFact,
  type DeviceRecordModel,
} from '../device-record/device-record-model'
import { deviceRecordTabSearch } from '../device-record/device-record-tabs'
import { PolicyAssignmentStateDetail } from '../policy-assignment-state/policy-assignment-state'
import {
  agentDeviceName,
  agentManagement,
  agentPlatform,
} from './all-devices-model'
import {
  presentation,
  reportedText,
  scopedQueryToSearchParams,
} from './device-detail-shared'

function livenessValue(
  liveness: DeviceWorkspace['device']['liveness'],
): ReactNode {
  if (liveness === null)
    return <StatusWord status="info" label="Not applicable" />
  if (liveness === 'never-seen')
    return <StatusWord status="info" label="Never seen" />
  return (
    <StatusWord
      status={liveness === 'current' ? 'ok' : 'warn'}
      warning="age"
      label={liveness === 'current' ? 'Current' : 'Stale'}
    />
  )
}

function complianceValue(compliance: DeviceWorkspace['compliance']): ReactNode {
  const status = (
    <StatusWord
      status={
        compliance?.status === 'compliant'
          ? 'ok'
          : compliance?.status === 'non-compliant'
            ? 'fail'
            : 'info'
      }
      label={
        compliance === null
          ? 'Homebrew result unavailable'
          : presentation(compliance.status)
      }
    />
  )
  if (
    compliance?.status !== 'non-compliant' ||
    compliance.lastViolationAt === null
  )
    return status
  const outcome =
    compliance.latestViolation?.outcome ?? compliance.latestOutcome
  const executionId =
    compliance.latestViolation?.executionId ??
    (outcome === 'containment-breach' || outcome === 'containment-unknown'
      ? compliance.latestExecutionId
      : null)
  return executionId === null ? (
    status
  ) : (
    <HomebrewBreachLink
      executionId={executionId}
      acceptedAt={compliance.lastViolationAt}
    >
      {status}
    </HomebrewBreachLink>
  )
}

const reportDate = new Intl.DateTimeFormat(undefined, {
  dateStyle: 'medium',
  timeStyle: 'short',
})

function HomebrewBreachLink({
  executionId,
  acceptedAt,
  children,
}: {
  readonly executionId: string
  readonly acceptedAt: string
  readonly children: ReactNode
}) {
  const location = useLocation()
  const parameters = scopedQueryToSearchParams(
    'complianceHistory',
    { search: executionId },
    new URLSearchParams(deviceRecordTabSearch(location.search, 'compliance')),
    { sort: 'acceptedAt', direction: 'desc' },
  )
  parameters.set('section', 'posture')
  const date = new Date(acceptedAt)
  return (
    <Link
      to={{ search: `?${parameters}`, hash: '#homebrew-compliance-history' }}
      state={location.state}
    >
      {children}
      {' · '}
      <time dateTime={date.toISOString()}>{reportDate.format(date)}</time>
    </Link>
  )
}

function LinkedEnrolment({ enrolmentId }: { readonly enrolmentId: string }) {
  const location = useLocation()
  const returnTo = new URLSearchParams(location.search).get('returnTo')
  const parameters = new URLSearchParams()
  if (returnTo !== null) parameters.set('returnTo', returnTo)
  return (
    <Link
      to={{
        pathname: `/devices/enrolments/${encodeURIComponent(enrolmentId)}`,
        search: parameters.toString(),
      }}
      state={location.state}
    >
      See enrolment
    </Link>
  )
}

/** The six facts an operator reads first, in priority order. */
export function agentRecordFacts(
  workspace: DeviceWorkspace,
  verifiedMDM?: MDMFleetEnrolmentDetail | null,
): readonly DeviceRecordFact[] {
  const device = workspace.device
  return [
    {
      id: 'liveness',
      label: 'Liveness',
      priority: 1,
      value: livenessValue(device.liveness),
    },
    {
      id: 'last-seen',
      label: 'Agent check-in',
      priority: 2,
      value:
        device.liveness === 'never-seen' ? (
          'No authoritative activity'
        ) : (
          <Timestamp value={{ kind: 'rfc3339', value: device.lastSeenAt }} />
        ),
    },
    {
      id: 'compliance',
      label: 'Homebrew compliance',
      priority: 3,
      value: complianceValue(workspace.compliance),
    },
    ...(verifiedMDM
      ? [
          {
            id: 'mdm-contact',
            label: 'MDM check-in',
            priority: 2,
            value: (
              <Timestamp
                value={{
                  kind: 'rfc3339',
                  value: verifiedMDM.enrolment.lastSeenAt,
                }}
              />
            ),
          },
        ]
      : verifiedMDM === undefined && device.mdmEnrolment?.status === 'enrolled'
        ? [
            {
              id: 'mdm-contact',
              label: 'MDM check-in',
              priority: 2,
              value: device.mdmEnrolment.inactivity ? (
                <Timestamp
                  value={{
                    kind: 'rfc3339',
                    value: device.mdmEnrolment.inactivity.lastSeenAt,
                  }}
                />
              ) : device.mdmEnrolment.enrolmentId ? (
                <LinkedEnrolment
                  enrolmentId={device.mdmEnrolment.enrolmentId}
                />
              ) : (
                'Contact unavailable here'
              ),
            },
          ]
        : []),
    {
      id: 'agent-evidence',
      label: 'Agent facts collected',
      priority: 3,
      value: device.facts ? (
        <Timestamp
          value={{ kind: 'rfc3339', value: device.facts.collectedAt }}
        />
      ) : (
        'No facts reported'
      ),
    },
    {
      id: 'authority',
      label: 'Authority',
      priority: 7,
      value: (
        <StatusWord
          status={device.authorityStatus === 'active' ? 'ok' : 'fail'}
          label={device.authorityStatus === 'active' ? 'Active' : 'Revoked'}
        />
      ),
    },
    {
      id: 'agent-version',
      label: 'Agent version',
      priority: 8,
      value: reportedText(device.sourceVersions?.agentVersion),
    },
    {
      id: 'policy-assignment',
      label: 'Policy assignment',
      priority: 4,
      value: <PolicyAssignmentStateDetail endpointId={device.id} />,
    },
  ]
}

/** The agent device record: one frame model fed by the endpoint workspace. */
export function agentDeviceRecordModel(
  workspace: DeviceWorkspace,
  actions: ReactNode,
  verifiedMDM?: MDMFleetEnrolmentDetail | null,
): DeviceRecordModel {
  const device = workspace.device
  const identifiers: DeviceRecordIdentifier[] = []
  const enrolmentId =
    verifiedMDM === undefined && device.mdmEnrolment?.status === 'enrolled'
      ? device.mdmEnrolment.enrolmentId
      : verifiedMDM?.enrolment.enrolmentId
  if (enrolmentId)
    identifiers.push({ label: 'Enrolment ID', value: enrolmentId })
  if (device.facts?.serialNumber)
    identifiers.push({
      label: 'Serial number',
      value: device.facts.serialNumber,
    })
  return createDeviceRecordModel({
    source: 'agent',
    id: device.id,
    title: agentDeviceName(device),
    subtitle: [
      reportedText(device.placement, 'No placement recorded'),
      // The device summary carries no model for a Linux device.
      ...(device.platform === 'linux'
        ? []
        : [
            reportedText(
              device.facts?.marketingName ?? device.facts?.modelIdentifier,
              'Model not reported',
            ),
          ]),
    ].join(' · '),
    platform: agentPlatform(device.platform),
    managementChannels:
      enrolmentId ||
      (verifiedMDM === undefined && agentManagement(device) === 'both')
        ? ['agent', 'mdm']
        : ['agent'],
    facts: agentRecordFacts(workspace, verifiedMDM),
    identifiers,
    actions,
  })
}
