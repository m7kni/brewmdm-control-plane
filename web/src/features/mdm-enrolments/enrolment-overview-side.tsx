import { useCallback, useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router'
import type {
  MDMCommandHistoryItem,
  MDMCommandHistoryPage,
  MDMFleetEnrolmentDetail,
  OwnerApiClient,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { toConsoleAPIError } from '../../lib/console-api-error'
import {
  Panel,
  StatusWord,
  Timestamp,
  type StatusWordStatus,
} from '../../components'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  deviceRecordTabSearch,
  type DeviceRecordTabId,
} from '../device-record/device-record-tabs'
import { loadDevice, type DeviceView } from '../mdm-posture/posture-api'
import {
  policyRuleLabel,
  ruleStateLabels,
  stateTones,
  verdictLabel,
  verdictTone,
  type Tone,
} from '../mdm-posture/presentation'
import { commandStateLabels } from './MDMCommandHistory'

export interface EnrolmentCheck {
  readonly sourceLabel?: string
  readonly id: string
  readonly label: string
  readonly status: StatusWordStatus
  readonly text: string
}

/** The most rows the Overview lists; the Activity tab has the rest. */
export const overviewActivityLimit = 5
/** The most posture rules named before the Compliance tab takes over. */
export const overviewRuleLimit = 4

export type OverviewRead<T> =
  | { readonly status: 'loading' | 'failed' | 'missing' }
  | { readonly status: 'ready'; readonly value: T }

const toneStatus: Readonly<Record<Tone, StatusWordStatus>> = {
  success: 'ok',
  warn: 'warn',
  danger: 'fail',
  info: 'info',
  neutral: 'info',
}

// The order rules are named in: a failure first, then what could not be judged.
const attentionStates = [
  'non-compliant',
  'evaluation-error',
  'stale',
  'unknown',
] as const

const unreadText = {
  loading: 'Loading',
  failed: 'Could not be read',
  missing: 'Not available',
} as const

/** The posture verdict, then the rules that need attention. */
export function postureChecks(
  read: OverviewRead<DeviceView>,
): readonly EnrolmentCheck[] {
  const overall = { id: 'posture', label: 'Compliance' }
  if (read.status !== 'ready')
    return [{ ...overall, status: 'info', text: unreadText[read.status] }]
  const { device, policy } = read.value
  const failing = attentionStates.flatMap((state) =>
    device.verdict.rules.filter((rule) => rule.state === state),
  )
  const named = failing
    .slice(0, overviewRuleLimit)
    .map((rule): EnrolmentCheck => ({
      id: `posture:${rule.ruleId}`,
      label:
        rule.minimumOSVersion === undefined
          ? policyRuleLabel(policy, rule.ruleId)
          : 'OS version',
      status: toneStatus[stateTones[rule.state]],
      text: ruleStateLabels[rule.state],
    }))
  const more = failing.length - named.length
  return [
    {
      ...overall,
      status: toneStatus[verdictTone(device.verdict)],
      text: verdictLabel(device.verdict),
    },
    ...named,
    ...(more > 0
      ? [
          {
            id: 'posture:more',
            label: 'Other rules',
            status: 'info' as const,
            text: `${more} more to check`,
          },
        ]
      : []),
  ]
}

const identityLabels = {
  // Short words: the Details list already spells out each renewal state.
  current: ['ok', 'Current'],
  due: ['warn', 'Due'],
  pending: ['warn', 'Pending'],
  failed: ['fail', 'Failed'],
  expired: ['fail', 'Expired'],
  unavailable: ['info', 'Not reported'],
} as const satisfies Record<
  NonNullable<MDMFleetEnrolmentDetail['identity']>['state'],
  readonly [StatusWordStatus, string]
>

function reportedBoolean(
  detail: MDMFleetEnrolmentDetail,
  name: string,
): boolean | null {
  if (detail.inventory.status !== 'observed') return null
  const item = detail.inventory.items.find(
    (candidate) => candidate.name === name && candidate.state === 'reported',
  )
  return typeof item?.value === 'boolean' ? item.value : null
}

function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? '' : 's'}`
}

function certificateResult(
  certificates: MDMFleetEnrolmentDetail['certificates'],
): Pick<EnrolmentCheck, 'status' | 'text'> {
  if (certificates.status === 'unavailable')
    return { status: 'info', text: 'Not reported' }
  const count = (expiry: string) =>
    certificates.items.filter((item) => item.expiry === expiry).length
  const expired = count('expired')
  const expiring = count('expiring')
  const unknown = count('unknown')
  if (expired > 0)
    return { status: 'fail', text: `${plural(expired, 'certificate')} expired` }
  if (expiring > 0)
    return {
      status: 'warn',
      text: `${plural(expiring, 'certificate')} expiring`,
    }
  // An unreadable certificate has no known expiry, so it is never called valid.
  if (unknown > 0)
    return {
      status: 'info',
      text: `${plural(unknown, 'certificate')} with unknown expiry`,
    }
  if (certificates.items.length === 0)
    return { status: 'info', text: 'None reported' }
  // The device reported more than is kept, so an omitted one may be expired.
  if (certificates.truncated)
    return { status: 'info', text: 'Retained list valid; list incomplete' }
  return { status: 'ok', text: 'All valid' }
}

/** The checks the loaded enrolment already carries. */
export function enrolmentChecks(
  detail: MDMFleetEnrolmentDetail,
): readonly EnrolmentCheck[] {
  const checks: EnrolmentCheck[] = []
  const { supervised } = detail.enrolment
  checks.push({
    id: 'supervision',
    label: 'Supervision',
    status: supervised === true ? 'ok' : 'info',
    text:
      supervised === null
        ? 'Not reported'
        : supervised
          ? 'Supervised'
          : 'Not supervised',
  })
  const lock = reportedBoolean(detail, 'IsActivationLockEnabled')
  checks.push({
    id: 'activation-lock',
    label: 'Activation Lock',
    status: lock === true ? 'ok' : 'info',
    text: lock === null ? 'Not reported' : lock ? 'Enabled' : 'Not enabled',
  })
  const identity =
    detail.identity === undefined ? null : identityLabels[detail.identity.state]
  checks.push({
    id: 'identity',
    label: 'Management identity',
    status: identity === null ? 'info' : identity[0],
    text: identity === null ? 'Not reported' : identity[1],
  })
  checks.push({
    id: 'certificates',
    label: 'Certificates',
    ...certificateResult(detail.certificates),
  })
  checks.push({
    id: 'declarative',
    label: 'Declarative management',
    status: detail.declarativeStatus === 'observed' ? 'ok' : 'info',
    text:
      detail.declarativeStatus === 'observed' ? 'Reporting' : 'Not reported',
  })
  if (detail.channelHold !== null)
    checks.push({
      id: 'channel-hold',
      label: 'Device channel',
      status: detail.channelHold.state === 'open' ? 'ok' : 'warn',
      text: detail.channelHold.state === 'open' ? 'Open' : 'Held',
    })
  return checks
}

export interface EnrolmentActivityRow {
  readonly sourceLabel?: string
  readonly id: string
  readonly label: string
  readonly at: string
}

const inventoryReplyLabels: Readonly<Record<string, string>> = {
  DeviceInformation: 'Device information reply',
  SecurityInfo: 'Security information reply',
  ProfileList: 'Installed profiles reply',
  CertificateList: 'Certificates reply',
  InstalledApplicationList: 'Installed applications reply',
  UserList: 'User list reply',
}

/**
 * Last contact, the newest MDM commands, then the enrolment itself. Where no
 * command is retained or none could be read, the newest inventory replies stand
 * in: they answer those commands, so both would say the same thing twice. The
 * enrolment's release and replacement history stays on the Activity tab.
 */
export function enrolmentActivity(
  detail: MDMFleetEnrolmentDetail,
  commands: readonly MDMCommandHistoryItem[] = [],
): readonly EnrolmentActivityRow[] {
  const queued = commands.map((command) => ({
    id: `command:${command.commandUuid}`,
    label: `${command.requestType}: ${commandStateLabels[command.state]}`,
    at: command.queuedAt,
  }))
  const replies = Object.entries(detail.inventoryAnswers ?? {}).flatMap(
    ([key, at]) =>
      at === null || at === undefined || inventoryReplyLabels[key] === undefined
        ? []
        : [{ id: `reply:${key}`, label: inventoryReplyLabels[key], at }],
  )
  const recent = (queued.length > 0 ? queued : replies)
    .sort((left, right) => Date.parse(right.at) - Date.parse(left.at))
    .slice(0, overviewActivityLimit - 2)
  return [
    {
      id: 'last-contact',
      label: 'Last MDM contact',
      at: detail.enrolment.lastSeenAt,
    },
    ...recent,
    { id: 'enrolled', label: 'Enrolled', at: detail.enrolment.createdAt },
  ]
}

// Read again when the record is reloaded, keeping the last answer meanwhile.
// An answer for another device or another session is never shown.
export function useOverviewRead<T>(
  record: object,
  id: string,
  load: (id: string) => Promise<T>,
): OverviewRead<T> | null {
  const { hasCapability, sessionIdentity } = useCapabilities()
  const mayRead = hasCapability('fleet.read')
  const [stored, setStored] = useState<{
    readonly id: string
    readonly sessionIdentity: object
    readonly read: OverviewRead<T>
  } | null>(null)
  useEffect(() => {
    if (!mayRead) return
    let current = true
    const store = (read: OverviewRead<T>) => {
      if (current) setStored({ id, sessionIdentity, read })
    }
    void load(id).then(
      (value) => store({ status: 'ready', value }),
      (error: unknown) =>
        store({ status: notFound(error) ? 'missing' : 'failed' }),
    )
    return () => {
      current = false
    }
  }, [record, id, load, mayRead, sessionIdentity])
  if (!mayRead) return null
  return stored?.id === id && stored.sessionIdentity === sessionIdentity
    ? stored.read
    : { status: 'loading' }
}

function notFound(error: unknown): boolean {
  const failure = toConsoleAPIError(error)
  return failure?.cause.kind === 'http-status' && failure.cause.status === 404
}

function TabLink({
  source,
  id,
  tab,
  children,
}: {
  readonly source: 'agent' | 'enrolment'
  readonly id: string
  readonly tab: DeviceRecordTabId
  readonly children: string
}) {
  const location = useLocation()
  return (
    <Link
      to={{
        pathname: deviceRecordHref(source, id),
        search: deviceRecordTabSearch(location.search, tab),
      }}
      state={location.state}
    >
      {children}
    </Link>
  )
}

/** The Overview's two short summaries; each links to the tab with the detail. */
export function OverviewSummary({
  source,
  id,
  checks,
  activity,
  activityNotice,
}: {
  readonly source: 'agent' | 'enrolment'
  readonly id: string
  readonly checks: readonly EnrolmentCheck[]
  readonly activity: readonly EnrolmentActivityRow[]
  readonly activityNotice: string | null
}) {
  return (
    <>
      <Panel>
        <section aria-label="Device checks">
          <div className="device-record__summary-heading">
            <h2>Device checks</h2>
            <TabLink source={source} id={id} tab="compliance">
              Compliance details
            </TabLink>
          </div>
          <ul className="device-record__summary-list">
            {checks.map((check) => (
              <li key={check.id}>
                <span className="device-record__summary-label">
                  {check.sourceLabel && <small>{check.sourceLabel} · </small>}
                  <span>{check.label}</span>
                </span>
                <StatusWord status={check.status} label={check.text} />
              </li>
            ))}
          </ul>
        </section>
      </Panel>
      <Panel>
        <section aria-label="Recent activity">
          <div className="device-record__summary-heading">
            <h2>Recent activity</h2>
            <TabLink source={source} id={id} tab="activity">
              All activity
            </TabLink>
          </div>
          {activityNotice === null ? null : (
            <p role="alert">{activityNotice}</p>
          )}
          <ul className="device-record__summary-list">
            {activity.map((row) => (
              <li key={row.id}>
                <span className="device-record__summary-label">
                  {row.sourceLabel && <small>{row.sourceLabel} · </small>}
                  <span>{row.label}</span>
                </span>
                <Timestamp value={{ kind: 'rfc3339', value: row.at }} />
              </li>
            ))}
          </ul>
        </section>
      </Panel>
    </>
  )
}

export function EnrolmentOverviewSide({
  detail,
  api,
  agent,
}: {
  readonly agent?: {
    readonly id: string
    readonly checks: readonly EnrolmentCheck[]
    readonly activity: readonly EnrolmentActivityRow[]
    readonly activityNotice: string | null
  }
  readonly detail: MDMFleetEnrolmentDetail
  readonly api: Pick<OwnerApiClient, 'getMDMCommandHistory'>
}) {
  const { enrolmentId } = detail.enrolment
  const posture = useOverviewRead(detail, enrolmentId, loadDevice)
  const loadCommands = useCallback(
    (id: string): Promise<MDMCommandHistoryPage> =>
      api.getMDMCommandHistory(id),
    [api],
  )
  const history = useOverviewRead(detail, enrolmentId, loadCommands)
  const checks = [
    ...(posture === null ? [] : postureChecks(posture)),
    ...enrolmentChecks(detail),
  ]
  const activity = enrolmentActivity(
    detail,
    history?.status === 'ready' ? history.value.commands : [],
  )
  const notice =
    history?.status === 'failed' ? 'MDM commands could not be read.' : null
  return (
    <OverviewSummary
      source={agent ? 'agent' : 'enrolment'}
      id={agent?.id ?? enrolmentId}
      checks={
        agent
          ? [...fromSource('Agent', agent.checks), ...fromSource('MDM', checks)]
          : checks
      }
      activity={
        agent
          ? [
              ...fromSource('Agent', agent.activity),
              ...fromSource('MDM', activity),
            ]
              .sort((left, right) => Date.parse(right.at) - Date.parse(left.at))
              .slice(0, overviewActivityLimit)
          : activity
      }
      activityNotice={
        [agent?.activityNotice, notice].filter(Boolean).join(' ') || null
      }
    />
  )
}

function fromSource<T extends EnrolmentCheck | EnrolmentActivityRow>(
  source: string,
  rows: readonly T[],
) {
  return rows.map((row) => ({
    ...row,
    id: source + ':' + row.id,
    sourceLabel: source,
  }))
}
