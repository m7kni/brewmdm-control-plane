import type { ReactNode } from 'react'
import type { DeviceWorkspace, MDMFleetEnrolmentDetail } from '../../admin-api'
import { SetupProgressPanel } from '../setup-progress/SetupProgressPanel'
import {
  StatusWord,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import {
  type EnrolmentCheck,
  type EnrolmentActivityRow,
  OverviewSummary,
  EnrolmentOverviewSide,
  overviewActivityLimit,
  postureChecks,
  useOverviewRead,
} from '../mdm-enrolments/enrolment-overview-side'
import {
  loadDevice,
  type DeviceView,
  type RuleResult,
} from '../mdm-posture/posture-api'
import {
  osVersionBoundsText,
  policyRuleLabel,
  ruleStateLabels,
} from '../mdm-posture/presentation'
import { HomebrewBreachExplanation } from './device-detail-compliance-panel'
import { ownerApi, presentation } from './device-detail-shared'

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

export function AgentOverview({
  workspace,
  linked,
  children,
}: {
  readonly workspace: DeviceWorkspace
  readonly linked: MDMFleetEnrolmentDetail | null
  readonly children: ReactNode
}) {
  const { id } = workspace.device
  // Posture is Apple state, so a Linux device has none to read.
  const posture = useOverviewRead(
    workspace,
    id,
    workspace.device.platform === 'linux' ? noPosture : loadDevice,
  )
  const agent = {
    id,
    checks: [
      ...(posture === null || workspace.device.platform === 'linux'
        ? []
        : postureChecks(posture).slice(0, 1)),
      ...agentChecks(workspace),
    ],
    activity: agentActivity(workspace),
    activityNotice:
      workspace.timelineState === 'failed'
        ? 'Agent activity could not be read.'
        : null,
  }
  const agentVersion = workspace.device.facts?.osVersion
  const mdmVersion = linked?.enrolment.osVersion
  return (
    <div className="device-record__overview">
      <div className="device-record__overview-main">
        {agentVersion && mdmVersion && agentVersion !== mdmVersion ? (
          <p role="status">
            OS versions differ. The agent reported {agentVersion} and MDM
            reported {mdmVersion}. Check the report times before acting.
          </p>
        ) : null}
        {workspace.compliance?.status === 'non-compliant' ? (
          <HomebrewBreachExplanation />
        ) : null}
        {posture?.status === 'ready' ? (
          <FailingRules view={posture.value} />
        ) : null}
        {linked && !linked.personallyOwned ? (
          <SetupProgressPanel
            key={linked.enrolment.enrolmentId}
            api={ownerApi.setupProgress}
            source="enrolment"
            id={linked.enrolment.enrolmentId}
            recordSnapshot={linked}
          />
        ) : null}
        {children}
      </div>
      <aside
        className="device-record__overview-side"
        aria-label="Device summary"
      >
        {linked ? (
          <EnrolmentOverviewSide detail={linked} api={ownerApi} agent={agent} />
        ) : (
          <OverviewSummary source="agent" {...agent} />
        )}
      </aside>
    </div>
  )
}

function FailingRules({ view }: { readonly view: DeviceView }) {
  const rules = view.device.verdict.rules.filter(
    (rule) => rule.state === 'non-compliant',
  )
  if (rules.length === 0) return null
  const columns: readonly TableColumn<
    RuleResult & { readonly reportTime?: never }
  >[] = [
    {
      key: 'ruleId',
      header: 'Rule',
      primary: true,
      render: (rule) => policyRuleLabel(view.policy, rule.ruleId),
    },
    {
      key: 'state',
      header: 'Compliance',
      render: (rule) => (
        <StatusWord status="fail" label={ruleStateLabels[rule.state]} />
      ),
    },
    {
      key: 'expected',
      header: 'Expected',
      render: (rule) =>
        osVersionBoundsText(rule) ??
        (rule.expected === 'true' ? 'Yes' : rule.expected),
    },
    {
      key: 'evidence',
      header: 'Reported',
      render: (rule) =>
        rule.evidence.length === 0
          ? 'No report'
          : rule.evidence.map((item, index) => (
              <div key={index}>
                {item.osVersion ??
                  item.restrictedApp?.name ??
                  item.restrictedApp?.bundleId ??
                  (item.observed === null
                    ? 'Unreadable'
                    : item.observed
                      ? 'Yes'
                      : 'No')}
              </div>
            )),
    },
    {
      key: 'reportTime',
      header: 'Report time',
      render: (rule) =>
        rule.evidence.length === 0
          ? 'No report'
          : rule.evidence.map((item, index) => (
              <div key={index}>
                <Timestamp
                  value={{ kind: 'rfc3339', value: item.observedAt }}
                />
              </div>
            )),
    },
  ]
  return (
    <Table
      caption="Failing rules"
      columns={columns}
      rows={rules}
      rowKey={(rule) => rule.ruleId}
      layout="cards"
    />
  )
}
