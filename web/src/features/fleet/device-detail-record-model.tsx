import type { ReactNode } from 'react'
import type { DeviceWorkspace } from '../../admin-api'
import { StatusWord, Timestamp } from '../../components'
import {
  createDeviceRecordModel,
  type DeviceRecordFact,
  type DeviceRecordModel,
} from '../device-record/device-record-model'
import { PolicyAssignmentStateDetail } from '../policy-assignment-state/policy-assignment-state'
import {
  agentDeviceName,
  agentManagement,
  agentPlatform,
} from './all-devices-model'
import { presentation, reportedText } from './device-detail-shared'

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
  return (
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
          ? 'Compliance unavailable'
          : presentation(compliance.status)
      }
    />
  )
}

/** The six facts an operator reads first, in priority order. */
export function agentRecordFacts(
  workspace: DeviceWorkspace,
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
      label: 'Last seen',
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
      label: 'Compliance',
      priority: 3,
      value: complianceValue(workspace.compliance),
    },
    {
      id: 'authority',
      label: 'Authority',
      priority: 4,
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
      priority: 5,
      value: reportedText(device.sourceVersions?.agentVersion),
    },
    {
      id: 'policy-assignment',
      label: 'Policy assignment',
      priority: 6,
      value: <PolicyAssignmentStateDetail endpointId={device.id} />,
    },
  ]
}

/** The agent device record: one frame model fed by the endpoint workspace. */
export function agentDeviceRecordModel(
  workspace: DeviceWorkspace,
  actions: ReactNode,
): DeviceRecordModel {
  const device = workspace.device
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
      agentManagement(device) === 'both' ? ['agent', 'mdm'] : ['agent'],
    facts: agentRecordFacts(workspace),
    actions,
  })
}
