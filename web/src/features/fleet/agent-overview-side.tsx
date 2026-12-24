import type { DeviceWorkspace } from '../../admin-api'
import {
  type EnrolmentCheck,
  type EnrolmentActivityRow,
  OverviewSummary,
  overviewActivityLimit,
  postureChecks,
  useOverviewRead,
} from '../mdm-enrolments/enrolment-overview-side'
import { loadDevice } from '../mdm-posture/posture-api'
import { presentation } from './device-detail-shared'

const inventoryCheck = {
  ready: ['ok', 'Reported'],
  absent: ['info', 'Not reported'],
  failed: ['info', 'Could not be read'],
} as const

const noPosture = () => new Promise<never>(() => {})

/** The checks the loaded endpoint workspace already carries. */
export function agentChecks(
  workspace: DeviceWorkspace,
): readonly EnrolmentCheck[] {
  const status = workspace.compliance?.status
  const [inventoryStatus, inventoryText] =
    inventoryCheck[workspace.inventoryState]
  return [
    {
      id: 'homebrew-policy',
      label: 'Homebrew policy',
      status:
        status === 'compliant'
          ? 'ok'
          : status === 'non-compliant'
            ? 'fail'
            : 'info',
      text: status === undefined ? 'Could not be read' : presentation(status),
    },
    {
      id: 'homebrew-inventory',
      label: 'Homebrew inventory',
      status: inventoryStatus,
      text: inventoryText,
    },
  ]
}

/** The newest check-ins and the enrolment, from the endpoint timeline. */
export function agentActivity(
  workspace: DeviceWorkspace,
): readonly EnrolmentActivityRow[] {
  return [...(workspace.timeline?.items ?? [])]
    .sort(
      (left, right) =>
        Date.parse(right.occurredAt) - Date.parse(left.occurredAt),
    )
    .slice(0, overviewActivityLimit)
    .map((item) => ({
      id: `${item.kind}:${item.occurredAt}`,
      label: item.kind === 'enrollment' ? 'Enrolled' : 'Agent check-in',
      at: item.occurredAt,
    }))
}

export function AgentOverviewSide({
  workspace,
}: {
  readonly workspace: DeviceWorkspace
}) {
  const { id } = workspace.device
  // Posture is Apple state, so a Linux device has none to read.
  const posture = useOverviewRead(
    workspace,
    id,
    workspace.device.platform === 'linux' ? noPosture : loadDevice,
  )
  return (
    <OverviewSummary
      source="agent"
      id={id}
      checks={[
        ...(posture === null || workspace.device.platform === 'linux'
          ? []
          : postureChecks(posture)),
        ...agentChecks(workspace),
      ]}
      activity={agentActivity(workspace)}
      activityNotice={
        workspace.timelineState === 'failed'
          ? 'Device activity could not be read.'
          : null
      }
    />
  )
}
