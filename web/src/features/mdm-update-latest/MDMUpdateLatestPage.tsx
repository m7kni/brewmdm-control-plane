import { deviceLocalTime } from '../../lib/timestamps'
import { useUnsavedChanges } from '../../components/unsaved-changes'
import {
  useCallback,
  useContext,
  useEffect,
  useId,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react'
import { Link } from 'react-router'
import { Button as PublishedButton, Input, NativeSelect } from '@m7kni/ui'
import { createOwnerApiClient } from '../../admin-api'
import {
  CapabilityContext,
  useCapabilities,
} from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  ErrorState,
  Field,
  FilterBar,
  IdentifierCopy,
  ListPage,
  PageHeader,
  Skeleton,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { loadEnrolmentNames } from '../mdm-local-admin/enrolment-names'
import {
  declarativeManagementAnchor,
  deviceRecordHref,
} from '../device-record/device-record-addressing'
import {
  publish,
  publishAcknowledged,
  type DeadlineAcknowledgement,
} from '../mdm-cohorts/cohort-api'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { deviceCountText } from '../../lib/device-count-text'
import { readCSRFCookie } from '../../lib/session-elevation'
import * as api from './update-latest-api'
import { DeviceGroupPolicyPicker } from './DeviceGroupPolicyPicker'
import './update-latest.css'

const ownerApi = createOwnerApiClient()

type Draft = {
  readonly delayDays: string
  readonly deadlineTime: string
  readonly majorUpgrades: api.MajorUpgrades
  readonly groupPriority?: string
}
type Drafts = Partial<Record<api.Scope, Draft>>
type ReloadDrafts = { role: api.Scope; draft: Draft } | 'reset' | null
type Notice = { readonly tone: 'info' | 'error'; readonly text: string }

const stateTones: Readonly<
  Record<api.ResolutionState, 'success' | 'warn' | 'info' | 'neutral'>
> = {
  resolved: 'success',
  held: 'warn',
  retained: 'info',
  pending: 'neutral',
  grouped: 'info',
  unresolved: 'warn',
}
const stateLabels: Readonly<Record<api.ResolutionState, string>> = {
  resolved: 'Resolved',
  held: 'Held',
  retained: 'Prior target kept',
  pending: 'Pending',
  grouped: 'By hardware',
  unresolved: 'Unresolved',
}

const deadlineTimePattern = /^([01]\d|2[0-3]):[0-5]\d:[0-5]\d$/u
const deadlineMinutePattern = /^([01]\d|2[0-3]):[0-5]\d$/u

export function normaliseDeadlineTime(value: string): string | null {
  const trimmed = value.trim()
  if (deadlineTimePattern.test(trimmed)) return trimmed
  if (deadlineMinutePattern.test(trimmed)) return `${trimmed}:00`
  return null
}

function draftOf(cohort: api.Cohort): Draft {
  return {
    delayDays: cohort.intent === null ? '' : String(cohort.intent.delayDays),
    deadlineTime: cohort.intent?.deadlineTime ?? '',
    majorUpgrades: cohort.intent?.majorUpgrades ?? 'include',
    ...(cohort.groupPriority === undefined
      ? {}
      : { groupPriority: String(cohort.groupPriority) }),
  }
}

// Keep local edits for cohorts still returned by the server. When a submitted
// draft is supplied, refresh the saved role only if that draft is still current.
export function draftsAfterReload(
  current: Readonly<Drafts>,
  cohorts: readonly api.Cohort[],
  saved: api.Scope | null,
  submitted?: Draft,
): Drafts {
  const next: Drafts = {}
  for (const cohort of cohorts) {
    const draft = current[cohort.role]
    const refresh =
      cohort.role === saved && (submitted === undefined || draft === submitted)
    next[cohort.role] =
      !refresh && draft !== undefined ? draft : draftOf(cohort)
  }
  return next
}

// acknowledgementOutcome reads what the server returned for one cohort after an
// acknowledgement. Stored means the cohort's resolution names this exact hold as
// acknowledged and the cohort carries no error; anything else reports what the
// server said.
export function acknowledgementOutcome(
  result: api.ResolveResult,
  target: api.Scope,
  shown: api.Hold,
): { stored: true } | { stored: false; text: string } {
  const label = api.scopeLabel(target)
  const item = result.roles.find((role) => role.role === target)
  if (item === undefined)
    return {
      stored: false,
      text: `The server returned no result for ${label}, so the extension was not stored.`,
    }
  if (item.error !== '')
    return {
      stored: false,
      text: `${label} extension was not stored: ${item.error}.`,
    }
  if (!api.holdsEqual(shown, item.resolution.acknowledged))
    return {
      stored: false,
      text: `${label} extension was not stored: the server left the cohort ${item.resolution.state}. ${item.resolution.reason}`,
    }
  return { stored: true }
}

// reasonBytes is the size the server bounds an acknowledgement reason by: the
// UTF-8 bytes of the trimmed text the console sends, not its characters.
export function reasonBytes(text: string): number {
  return new TextEncoder().encode(text.trim()).length
}

// resolveNotice says what a re-resolution did cohort by cohort. A cohort is its
// own transaction, so a call can commit one and refuse another: the notice names
// each, and never reports the whole call as done when a cohort was refused.
export function resolveNotice(result: api.ResolveResult): Notice {
  const refused = result.roles.filter((item) => item.outcome === 'refused')
  const committed = result.roles.filter((item) => item.outcome === 'committed')
  if (refused.length === 0) {
    const held = committed.filter(
      (item) => item.resolution.state === 'held',
    ).length
    return {
      tone: 'info',
      text:
        held > 0
          ? `Re-resolved. ${held} cohort${held === 1 ? ' is' : 's are'} held until the extension is acknowledged.`
          : 'Re-resolved.',
    }
  }
  const refusals = refused
    .map((item) => `${api.scopeLabel(item.role)} refused: ${item.error}.`)
    .join(' ')
  const done =
    committed.length === 0
      ? 'No cohort was re-resolved.'
      : `${committed.map((item) => api.scopeLabel(item.role)).join(' and ')} re-resolved.`
  return { tone: 'error', text: `${done} ${refusals}` }
}

function failureText(error: unknown, fallback: string): string {
  return error instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(error)
    : fallback
}

const groupHoldText =
  "Held. This group's deadline is not pinned by a stored target (group-prior-unpersisted). This is expected, not an error. Nothing new is published for it and any enforcement already in place stays."

function familyLabel(role: api.Scope): string {
  return role === 'ios' ? 'iOS or iPadOS' : 'macOS'
}

function groupColumns(
  names: DeviceNames,
  role: api.Scope,
): readonly TableColumn<api.Group>[] {
  return [
    {
      key: 'key',
      header: 'Target',
      primary: true,
      render: (group) => {
        const target = group.resolution.effective
        if (target === null)
          return `${familyLabel(role)} ${group.key}: ${group.resolution.reason}`
        return group.key === target.productVersion
          ? targetText(target, role)
          : `${group.key}: ${targetText(target, role)}`
      },
    },
    {
      key: 'hardware',
      header: 'Hardware',
      render: (group) => group.hardware.join(', '),
    },
    {
      key: 'deviceIds',
      header: 'Devices',
      render: (group) => String(group.deviceIds.length),
    },
    {
      key: 'resolution',
      header: 'State',
      render: (group) => (
        <>
          {group.holdReason !== '' ? groupHoldText : group.resolution.state}
          {group.provisional
            ? ' Provisional: not stored yet, so its deadline is counted from today and is fixed when the cohorts are next resolved.'
            : ''}
        </>
      ),
    },
    {
      key: 'holdReason',
      header: 'Deadline (device-local)',
      render: (group) =>
        group.resolution.effective
          ? deviceLocalTime(group.resolution.effective.deadline)
          : 'None',
    },
    {
      key: 'aheadDeviceIds',
      header: 'Already on a newer release (asked for nothing)',
      render: (group) => (
        <DeviceRefs ids={group.aheadDeviceIds} names={names} />
      ),
    },
  ]
}

function storedGroupColumns(
  role: api.Scope,
  review?: (key: string) => void,
  unavailable = false,
): readonly TableColumn<api.StoredGroup>[] {
  const columns: TableColumn<api.StoredGroup>[] = [
    {
      key: 'key',
      header: 'Target',
      primary: true,
      render: (stored) => `${familyLabel(role)} ${stored.key}`,
    },
    {
      key: 'hardware',
      header: 'Hardware',
      render: (stored) => stored.hardware.join(', ') || 'None',
    },
    {
      key: 'accepted',
      header: 'Deadline (device-local)',
      render: (stored) => deviceLocalTime(stored.accepted.deadline),
    },
    {
      key: 'resolvedAt',
      header: 'Stored',
      render: (stored) => (
        <Timestamp value={{ kind: 'rfc3339', value: stored.resolvedAt }} />
      ),
    },
    {
      key: 'hold',
      header: 'Notes',
      render: (stored) => (
        <>
          {stored.hold !== null
            ? `Held: the target would extend it to ${deviceLocalTime(stored.hold.afterDeadline)} and needs an exact acknowledgement. `
            : ''}
          {stored.acknowledged !== null
            ? `Extended from ${deviceLocalTime(stored.acknowledged.beforeDeadline)} by an acknowledgement. `
            : ''}
          {stored.vacatedAt !== null ? (
            <>
              No devices since{' '}
              <Timestamp value={{ kind: 'rfc3339', value: stored.vacatedAt }} />
              .
            </>
          ) : null}
        </>
      ),
    },
  ]
  if (review !== undefined) {
    columns.push({
      key: 'acknowledged',
      header: 'Action',
      hideable: false,
      render: (stored) => (
        <Button
          variant="secondary"
          disabled={unavailable || stored.hold !== null}
          onClick={() => review(stored.key)}
        >
          Review publication
        </Button>
      ),
    })
  }
  return columns
}

export const unavailableDeviceName = 'Device name unavailable'
export type DeviceNames = ReadonlyMap<string, string>

export function deviceLabel(names: DeviceNames, id: string): string {
  return names.get(id) ?? unavailableDeviceName
}

const heldReasonLabels: Readonly<Record<api.HeldDevice['reason'], string>> = {
  'update-ineligible': 'Not eligible for enforcement',
  'hardware-unknown': 'Hardware unknown',
  'os-version-unknown': 'OS version unknown',
  'hardware-unlisted': 'Hardware not listed',
  'target-lowered': 'Target lowered',
}

function targetText(update: api.ResolvedUpdate, role: api.Scope): string {
  return `${familyLabel(role)} ${update.productVersion}${
    update.targetBuildVersion !== null
      ? ` (build ${update.targetBuildVersion})`
      : update.builds.length > 0
        ? ` (builds ${update.builds.join(', ')})`
        : ''
  }`
}

// Search the whole update snapshot. Only the displayed rows are paged:
// publishing and deadline confirmations still use the complete preview.
function DevicePage<T>({
  items,
  label,
  searchText,
  children,
}: {
  readonly items: readonly T[]
  readonly label: string
  readonly searchText: (item: T) => string
  readonly children: (rows: readonly T[]) => ReactNode
}) {
  const id = useId()
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(0)
  const size = 25
  if (items.length <= size) return children(items)
  const term = query.trim().toLowerCase()
  const matches =
    term === ''
      ? items
      : items.filter((item) => searchText(item).toLowerCase().includes(term))
  const last = Math.max(0, Math.ceil(matches.length / size) - 1)
  const current = Math.min(page, last)
  const start = current * size
  return (
    <>
      <FilterBar label={label}>
        <Field id={id} label={label}>
          <Input
            type="search"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value)
              setPage(0)
            }}
          />
        </Field>
        {matches.length > 0 ? (
          <span>
            {start + 1}–{Math.min(start + size, matches.length)} of{' '}
            {matches.length}
          </span>
        ) : null}
        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={current === 0}
          onClick={() => setPage(current - 1)}
        >
          Previous page
        </Button>
        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={current === last}
          onClick={() => setPage(current + 1)}
        >
          Next page
        </Button>
      </FilterBar>
      {matches.length === 0 ? (
        <p>No devices match your search.</p>
      ) : (
        children(matches.slice(start, start + size))
      )}
    </>
  )
}

// Devices with no enforcement, named by device. The id stays reachable by copy.
export function HeldDevicesTable({
  devices,
  names,
}: {
  readonly devices: readonly api.HeldDevice[]
  readonly names: DeviceNames
}) {
  const session = useContext(CapabilityContext)
  const canOpenEnrolment =
    session !== null && consoleLinkVisible('mdm-enrolment-detail', session)
  const columns: readonly TableColumn<api.HeldDevice>[] = [
    {
      key: 'deviceId',
      header: 'Device',
      primary: true,
      render: ({ deviceId }) => {
        const label = deviceLabel(names, deviceId)
        // Keep a row visible even if the response has no addressable enrolment ID.
        if (
          !canOpenEnrolment ||
          deviceId === '' ||
          deviceId === '.' ||
          deviceId === '..'
        )
          return label
        return <Link to={deviceRecordHref('enrolment', deviceId)}>{label}</Link>
      },
    },
    { key: 'hardware', header: 'Hardware', render: (d) => d.hardware || '-' },
    {
      key: 'reason',
      header: 'Why no target',
      render: (d) => heldReasonLabels[d.reason],
    },
    { key: 'detail', header: 'Detail', render: (d) => d.detail },
    {
      key: 'id' as keyof api.HeldDevice & string,
      header: 'Device ID',
      render: (d) => <IdentifierCopy value={d.deviceId} label="device ID" />,
    },
  ]
  return (
    <DevicePage
      items={devices}
      label="Search devices without a target"
      searchText={(d) =>
        [
          deviceLabel(names, d.deviceId),
          d.deviceId,
          d.hardware,
          heldReasonLabels[d.reason],
          d.detail,
        ].join(' ')
      }
    >
      {(rows) => (
        <Table
          caption="Devices without a target"
          columns={columns}
          rows={rows}
          rowKey={(d) => d.deviceId}
          layout="cards"
        />
      )}
    </DevicePage>
  )
}

function DeviceRefs({
  ids,
  names,
}: {
  readonly ids: readonly string[]
  readonly names: DeviceNames
}) {
  if (ids.length === 0) return <>None</>
  return (
    <details>
      <summary>
        {ids.length} device{ids.length === 1 ? '' : 's'}
      </summary>
      <DevicePage
        items={ids}
        label="Search devices on a newer release"
        searchText={(id) => deviceLabel(names, id) + ' ' + id}
      >
        {(rows) => (
          <ul>
            {rows.map((id) => (
              <li key={id}>
                {deviceLabel(names, id)}{' '}
                <IdentifierCopy value={id} label="device ID" />
              </li>
            ))}
          </ul>
        )}
      </DevicePage>
    </details>
  )
}

function intentText(intent: api.Intent | null): string {
  return intent === null
    ? 'No intent is set for this cohort.'
    : `${intent.delayDays} days delay, deadline ${intent.deadlineTime}, major upgrades ${intent.majorUpgrades === 'exclude' ? 'excluded' : 'included'}`
}

function CohortDeadline({
  value,
  label,
}: {
  readonly value: string
  readonly label?: string
}) {
  return (
    <span className="update-latest__note">
      {label === undefined ? (
        <span className="sr-only">Device-local deadline </span>
      ) : (
        `${label} `
      )}
      <time dateTime={value}>{deviceLocalTime(value)}</time>
    </span>
  )
}

function TargetPreview({ cohort }: { readonly cohort: api.Cohort }) {
  const [first] = cohort.groups
  if (first === undefined) return <>No current target</>
  if (cohort.groups.length > 1) {
    const [earliest] = cohort.groups
      .flatMap(({ resolution }) =>
        resolution.effective === null ? [] : [resolution.effective.deadline],
      )
      .sort()
    return (
      <>
        {cohort.groups.length} hardware groups
        {earliest === undefined ? null : (
          <CohortDeadline value={earliest} label="Earliest deadline" />
        )}
      </>
    )
  }
  const target = first.resolution.effective
  const accepted = cohort.accepted
  if (
    target !== null &&
    accepted !== null &&
    target.productVersion === accepted.productVersion &&
    target.targetBuildVersion === accepted.targetBuildVersion &&
    target.deadline === accepted.deadline &&
    target.builds.length === accepted.builds.length &&
    target.builds.every((build, index) => build === accepted.builds[index])
  )
    return (
      <>
        Matches accepted
        <span className="update-latest__note">
          {deviceCountText(first.deviceIds.length)}
        </span>
      </>
    )
  return (
    <>
      {target === null
        ? 'No current target'
        : `${familyLabel(cohort.role)} ${target.productVersion}`}
      {' · '}
      {deviceCountText(first.deviceIds.length)}
      {target === null ? null : <CohortDeadline value={target.deadline} />}
    </>
  )
}

type CohortSortKey = 'scope' | 'state'

function cohortScope(cohort: api.Cohort): string {
  return api.scopeLabel(cohort.role, cohort.groupName)
}

function cohortState(cohort: api.Cohort): string {
  if (cohort.preview === null) return 'No resolution'
  if (cohort.preview.state === 'held' && cohort.preview.hold !== null)
    return 'Extension held'
  return stateLabels[cohort.preview.state]
}

// The summary stays in the row. Intent, groups and held devices open in the
// cohort drawer.
export function CohortsTable({
  view,
  readiness,
  onReview,
  search = '',
}: {
  readonly view: api.View
  readonly readiness: api.BootstrapPreview | null
  readonly onReview: (role: api.Scope) => void
  readonly search?: string
}) {
  const [sort, setSort] = useState<TableSort<CohortSortKey> | null>(null)
  type CohortRow = api.Cohort & {
    readonly bootstrap: api.BootstrapCounts | undefined
  }
  const term = search.trim().toLowerCase()
  const rows: CohortRow[] = view.roles
    .filter((cohort) =>
      [cohortScope(cohort), cohortState(cohort)].some((value) =>
        value.toLowerCase().includes(term),
      ),
    )
    .map((cohort) => ({
      ...cohort,
      bootstrap: readiness?.roles.find((item) => item.role === cohort.role)
        ?.bootstrap,
    }))
  if (sort !== null) {
    const sortValue = sort.key === 'scope' ? cohortScope : cohortState
    const direction = sort.direction === 'ascending' ? 1 : -1
    rows.sort(
      (left, right) =>
        direction * sortValue(left).localeCompare(sortValue(right)),
    )
  }
  const columns: readonly TableColumn<CohortRow, CohortSortKey>[] = [
    {
      key: 'role',
      header: 'Policy scope',
      primary: true,
      sortKey: 'scope',
      render: (c) => (
        <>
          {cohortScope(c)}{' '}
          {c.groupPriority === undefined ? (
            <span className="update-latest__default">Default</span>
          ) : c.groupName === undefined ? (
            <Badge tone="warn">Group removed</Badge>
          ) : (
            <Badge tone="info">
              {c.groupPriority === 0
                ? 'Inactive'
                : `Priority ${c.groupPriority}`}
            </Badge>
          )}
        </>
      ),
    },
    {
      key: 'preview',
      header: 'State',
      sortKey: 'state',
      render: (c) => (
        <>
          {c.error !== '' ? <span role="alert">Resolution error </span> : null}
          {c.preview === null ? (
            cohortState(c)
          ) : (
            <Badge tone={stateTones[c.preview.state]}>{cohortState(c)}</Badge>
          )}
        </>
      ),
    },
    {
      key: 'accepted',
      header: 'Accepted target',
      render: (c) =>
        c.accepted === null ? (
          'Not accepted'
        ) : (
          <>
            {familyLabel(c.role)} {c.accepted.productVersion}
            <CohortDeadline value={c.accepted.deadline} />
          </>
        ),
    },
    {
      key: 'groups',
      header: 'Target preview',
      render: (c) => <TargetPreview cohort={c} />,
    },
    {
      key: 'intent',
      header: 'Intent',
      render: ({ intent }) =>
        intent === null
          ? 'No intent'
          : `${intent.delayDays}-day delay · ${intent.deadlineTime.replace(/:00$/u, '')}`,
    },
    {
      key: 'heldDevices',
      header: 'No target',
      render: (c) => String(c.heldDevices.length),
    },
    {
      key: 'bootstrap',
      header: 'Bootstrap token',
      render: (c) => {
        if (c.role === 'ios') return 'Not applicable'
        const counts = c.bootstrap
        return counts === undefined
          ? 'Unavailable'
          : `${counts.escrowed + counts.notRequired} ready, ${counts.missing + counts.unknown} may need approval`
      },
    },
    {
      key: 'storedGroups',
      header: 'Details',
      hideable: false,
      render: (c) => (
        <PublishedButton
          type="button"
          variant="outline"
          size="sm"
          aria-label={`Review ${cohortScope(c)}`}
          onClick={() => onReview(c.role)}
        >
          Review
        </PublishedButton>
      ),
    },
  ]
  return (
    <Table
      caption="Enforce-latest cohorts"
      columns={columns}
      rows={rows}
      rowKey={(c) => c.role}
      layout="cards"
      density="dense"
      empty="No cohorts match your search."
      sort={sort}
      onSortChange={setSort}
    />
  )
}

const applicabilityLabels: Readonly<Record<string, string>> = {
  'no-enforcement': 'No published enforcement',
  compliant: 'At target',
  'already-newer': 'Already newer',
  applicable: 'Target offered by Apple',
  'not-applicable': 'Target not offered to this device',
  unknown: 'Availability unknown',
}

function MobileDeviceStatus({
  readiness,
  canOpenEnrolment,
  canEnableDDM,
}: {
  readonly readiness: api.BootstrapPreview | null
  readonly canOpenEnrolment: boolean
  readonly canEnableDDM: boolean
}) {
  if (readiness === null) return <p>iPhone and iPad status is unavailable.</p>
  if (readiness.mobileDevices.length === 0)
    return <p>No enrolled iPhone or iPad was found.</p>
  const columns: readonly TableColumn<api.MobileUpdateStatus>[] = [
    {
      key: 'name',
      header: 'Device',
      primary: true,
      render: (device) =>
        canOpenEnrolment ? (
          <Link
            to={consoleHref('mdm-enrolment-detail', { enrolmentId: device.id })}
          >
            {device.name}
          </Link>
        ) : (
          device.name
        ),
    },
    {
      key: 'version',
      header: 'Reported OS',
      render: (device) => (
        <>
          {device.version ?? 'Unknown'}{' '}
          {device.observedAt === null ? null : (
            <Timestamp value={{ kind: 'rfc3339', value: device.observedAt }} />
          )}
        </>
      ),
    },
    {
      key: 'targets',
      header: 'Published target',
      render: (device) => device.targets.join(', ') || 'None',
    },
    {
      key: 'applicability',
      header: 'Enforcement status',
      render: (device) => (
        <>
          {device.refusal ||
            applicabilityLabels[device.applicability] ||
            'Unknown'}
          {device.needsDeclarativeEnablement && canEnableDDM ? (
            <>
              {' '}
              <Link
                to={`${deviceRecordHref('enrolment', device.id, 'configuration')}#${declarativeManagementAnchor}`}
              >
                Enable declarative management
              </Link>
            </>
          ) : null}
        </>
      ),
    },
    {
      key: 'installState',
      header: 'Reported installation',
      render: (device) => (
        <>
          {device.installState ?? 'Not reported'}{' '}
          {device.installObservedAt === null ? null : (
            <Timestamp
              value={{ kind: 'rfc3339', value: device.installObservedAt }}
            />
          )}
        </>
      ),
    },
  ]
  return (
    <DevicePage
      items={readiness.mobileDevices}
      label="Search iPhone and iPad status"
      searchText={(device) =>
        [
          device.name,
          device.id,
          device.version,
          device.targets.join(', '),
          device.refusal || applicabilityLabels[device.applicability],
          device.installState,
        ].join(' ')
      }
    >
      {(rows) => (
        <Table
          caption="iPhone and iPad update status"
          columns={columns}
          rows={rows}
          rowKey={(device) => device.id}
        />
      )}
    </DevicePage>
  )
}

function MobilePublicationConfirmation({
  target,
  preview,
  reasonLimit,
  busy,
  onCancel,
  onConfirm,
}: {
  readonly target: string
  readonly preview: api.MobilePublicationPreview
  readonly reasonLimit: number
  readonly busy: boolean
  readonly onCancel: () => void
  readonly onConfirm: (acks: readonly DeadlineAcknowledgement[]) => void
}) {
  const [reasons, setReasons] = useState<Record<number, string>>({})
  const challenge = preview.deadlineChallenge
  const extensions = challenge?.extensions ?? []
  const missingReason = extensions.some((_, index) => {
    const reason = (reasons[index] ?? '').trim()
    return reason === '' || reasonBytes(reason) > reasonLimit
  })
  const { add, change, withdraw } = preview.counts
  return (
    <ConfirmWithBlastRadius
      open
      title="Publish iPhone and iPad update?"
      actionLabel="Publish update"
      object={{ kind: 'Update', name: target }}
      blastRadius={
        `${add} new, ${change} changed and ${withdraw} withdrawn enforcements.` +
        (challenge === null
          ? ''
          : ` Also requests ${extensions.length} deadline ${extensions.length === 1 ? 'extension' : 'extensions'} listed below.`)
      }
      impact={{
        kind: 'fleet-change',
        description:
          'Eligible devices receive a deadline in their local time. Publication is not proof of installation.',
      }}
      busy={busy}
      confirmDisabled={missingReason}
      onCancel={onCancel}
      onConfirm={() => {
        if (missingReason) return
        onConfirm(
          challenge === null
            ? []
            : extensions.map((extension, index) => ({
                ...extension,
                reason: (reasons[index] ?? '').trim(),
                mutationFingerprint: challenge.fingerprint,
              })),
        )
      }}
    >
      {challenge === null ? null : (
        <>
          <p>
            These deadline changes apply to individual device enrolments. An
            intent acknowledgement does not approve them. Only an Owner or Admin
            can approve the changes below at publication.
          </p>
          <ul>
            {extensions.map((extension, index) => {
              const { enrolmentId, version, beforeDeadline, afterDeadline } =
                extension
              const reason = reasons[index] ?? ''
              return (
                <li
                  key={`${enrolmentId}/${version}/${beforeDeadline}/${afterDeadline}`}
                >
                  <p>
                    Enrolment <code>{enrolmentId}</code>: OS {version} deadline
                    moves from {deviceLocalTime(beforeDeadline)} to{' '}
                    {deviceLocalTime(afterDeadline)} (device-local).
                  </p>
                  <Field
                    id={`mobile-publication-reason-${index}`}
                    label={`Deadline extension reason ${index + 1}`}
                    hint={`At most ${reasonLimit} UTF-8 bytes, not characters.`}
                    error={
                      reasonBytes(reason.trim()) > reasonLimit
                        ? 'This reason is too long.'
                        : undefined
                    }
                  >
                    <textarea
                      value={reason}
                      disabled={busy}
                      onChange={(event) => {
                        const value = event.target.value
                        setReasons((existing) => ({
                          ...existing,
                          [index]: value,
                        }))
                      }}
                      rows={2}
                    />
                  </Field>
                </li>
              )
            })}
          </ul>
        </>
      )}
    </ConfirmWithBlastRadius>
  )
}

export function MDMUpdateLatestPage() {
  const session = useCapabilities()
  const { hasCapability, sessionIdentity } = session
  const canOpenEnrolment = consoleLinkVisible('mdm-enrolment-detail', session)
  const mayRead = hasCapability('operations.read')
  const mayWrite = hasCapability('operations.create')
  const mayPickGroup = mayWrite && hasCapability('device-groups.read')
  // The server decides who may acknowledge an extension and refuses anyone
  // else; the console takes no decision from a role name.
  const mayAcknowledge = mayWrite
  const [view, setView] = useState<api.View | null>(null)
  const [readiness, setReadiness] = useState<api.BootstrapPreview | null>(null)
  const [names, setNames] = useState<DeviceNames>(new Map())
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState<api.Scope | null>(null)
  const [pickingGroup, setPickingGroup] = useState(false)
  const [newGroup, setNewGroup] = useState<api.Cohort | null>(null)
  const [loading, setLoading] = useState(true)
  const [failed, setFailed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<Notice | null>(null)
  const [drafts, setDrafts] = useState<Drafts>({})
  const [reasons, setReasons] = useState<Partial<Record<api.Scope, string>>>({})
  const [confirming, setConfirming] = useState<api.Scope | null>(null)
  const [prepared, setPrepared] = useState<{
    key: string
    preview: api.MobilePublicationPreview
    sessionIdentity: object
    view: api.View
    csrf: string | null
  } | null>(null)
  // Dismissing a cohort keeps its draft. Leaving this page loses all cohorts.
  useUnsavedChanges(
    Object.values(reasons).some(Boolean) ||
      [...(view?.roles ?? []), ...(newGroup ? [newGroup] : [])].some(
        (cohort) => {
          const draft = drafts[cohort.role]
          if (!draft) return false
          const saved = draftOf(cohort)
          return (
            draft.delayDays !== saved.delayDays ||
            (normaliseDeadlineTime(draft.deadlineTime) ??
              draft.deadlineTime) !== saved.deadlineTime ||
            draft.majorUpgrades !== saved.majorUpgrades ||
            draft.groupPriority !== saved.groupPriority
          )
        },
      ),
  )
  const activePrepared =
    mayWrite &&
    selected === 'ios' &&
    prepared?.sessionIdentity === sessionIdentity &&
    prepared.view === view
      ? prepared
      : null

  const load = useCallback(async (reload: ReloadDrafts = null) => {
    setLoading(true)
    setFailed(false)
    try {
      const loaded = await api.loadView()
      setView(loaded)
      setDrafts((current) =>
        reload === 'reset'
          ? draftsAfterReload({}, loaded.roles, null)
          : draftsAfterReload(
              current,
              loaded.roles,
              reload?.role ?? null,
              reload?.draft,
            ),
      )
      return loaded
    } catch {
      setView(null)
      setFailed(true)
      return null
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!mayRead) return
    const frame = window.requestAnimationFrame(() => {
      void load()
      void api.loadBootstrapReadiness().then(setReadiness)
    })
    return () => window.cancelAnimationFrame(frame)
  }, [load, mayRead])

  const needsNames =
    canOpenEnrolment &&
    (view?.roles.some(
      (cohort) =>
        cohort.role !== 'ios' &&
        (cohort.heldDevices.length > 0 ||
          cohort.groups.some((group) => group.aheadDeviceIds.length > 0)),
    ) ??
      false)
  useEffect(() => {
    if (!needsNames) return
    let current = true
    void loadEnrolmentNames(ownerApi).then((loaded) => {
      if (current) setNames(loaded)
    })
    return () => {
      current = false
    }
  }, [needsNames])

  if (!mayRead)
    return (
      <section className="console-page">
        <PageHeader title="OS updates" />
        <ErrorState message="Reading the enforce-latest intents requires the operations.read capability." />
      </section>
    )

  const cohortOf = (target: api.Scope) =>
    view?.roles.find((cohort) => cohort.role === target) ??
    (newGroup?.role === target ? newGroup : undefined)

  async function save(event: FormEvent<HTMLFormElement>, cohort: api.Cohort) {
    event.preventDefault()
    const draft = drafts[cohort.role] ?? draftOf(cohort)
    if (view === null) return
    const days = Number(draft.delayDays)
    if (!/^\d{1,3}$/u.test(draft.delayDays) || days > view.maximumDelayDays) {
      setNotice({
        tone: 'error',
        text: `Enter a delay from 0 to ${view.maximumDelayDays} days.`,
      })
      return
    }
    const deadlineTime = normaliseDeadlineTime(draft.deadlineTime)
    if (deadlineTime === null) {
      setNotice({
        tone: 'error',
        text:
          draft.deadlineTime.trim() === ''
            ? 'Choose a device-local deadline time. No default is applied.'
            : 'Enter a valid device-local deadline time (HH:MM or hh:mm:ss).',
      })
      return
    }
    const priority =
      draft.groupPriority === undefined
        ? undefined
        : Number(draft.groupPriority)
    if (
      priority !== undefined &&
      (!/^\d+$/u.test(draft.groupPriority ?? '') ||
        !Number.isSafeInteger(priority))
    ) {
      setNotice({
        tone: 'error',
        text: 'Enter a whole-number priority, or zero to deactivate.',
      })
      return
    }
    setBusy(true)
    setNotice(null)
    try {
      await api.setIntent(
        cohort.role,
        {
          delayDays: days,
          deadlineTime,
          majorUpgrades: draft.majorUpgrades,
        },
        cohort.intentRevision,
        priority,
      )
      await load({ role: cohort.role, draft })
      setNewGroup(null)
      setNotice({
        tone: 'info',
        text: `${api.scopeLabel(cohort.role, cohort.groupName)} intent saved.`,
      })
    } catch (error) {
      await load()
      setNotice({
        tone: 'error',
        text: failureText(
          error,
          'The intent could not be saved. It may have changed since you read it; review the current values and try again.',
        ),
      })
    } finally {
      setBusy(false)
    }
  }

  async function resolve() {
    if (view === null) return
    const input: api.ResolveInput = { acknowledgements: {} }
    setBusy(true)
    setNotice(null)
    try {
      const result = await api.resolveAll(input)
      await load()
      setNotice(resolveNotice(result))
    } catch (error) {
      await load()
      setNotice({
        tone: 'error',
        text: failureText(
          error,
          'Re-resolution failed. Check the update catalogue state and try again.',
        ),
      })
    } finally {
      setBusy(false)
    }
  }

  // The hold can move as the clock passes the furthest device offset, so an
  // acknowledgement is only sent for the hold read again just now, and only when
  // it is the hold the owner was looking at.
  async function acknowledge(target: api.Scope) {
    const shown = cohortOf(target)?.preview?.hold ?? null
    const reason = (reasons[target] ?? '').trim()
    if (shown === null || reason === '') return
    setBusy(true)
    setNotice(null)
    try {
      const fresh = await api.loadView()
      const current =
        fresh.roles.find((cohort) => cohort.role === target)?.preview?.hold ??
        null
      if (!api.holdsEqual(shown, current)) {
        await load()
        setNotice({
          tone: 'error',
          text: 'The held extension changed while you were reviewing it. Review the current extension and acknowledge it again.',
        })
        return
      }
      const result = await api.resolveAll({
        acknowledgements: { [target]: { ...shown, reason } },
      })
      // The call succeeding is not the acknowledgement being stored: say
      // "stored" only when the server returned this cohort's resolution with the
      // exact acknowledgement applied and no error.
      const outcome = acknowledgementOutcome(result, target, shown)
      await load()
      if (outcome.stored) {
        setReasons((existing) => ({ ...existing, [target]: '' }))
        setNotice({
          tone: 'info',
          text: `${api.scopeLabel(target, cohortOf(target)?.groupName)} extension acknowledged and stored.`,
        })
      } else {
        setNotice({ tone: 'error', text: outcome.text })
      }
    } catch (error) {
      await load()
      setNotice({
        tone: 'error',
        text: failureText(error, 'The extension could not be acknowledged.'),
      })
    } finally {
      setConfirming(null)
      setBusy(false)
    }
  }

  async function reviewPublication(key: string) {
    if (view === null) return
    const csrf = readCSRFCookie(document.cookie)
    setPrepared(null)
    setBusy(true)
    setNotice(null)
    try {
      const preview = await api.prepareMobilePublication(key)
      if (!preview.publishable && preview.deadlineChallenge === null) {
        setNotice({
          tone: 'error',
          text: `Publication is held: ${preview.counts.unknown} unknown and ${preview.counts.conflicting} conflicting targets.`,
        })
        return
      }
      if (
        preview.deadlineChallenge === null &&
        preview.counts.add + preview.counts.change + preview.counts.withdraw ===
          0
      ) {
        setNotice({
          tone: 'info',
          text: 'This target has no changes to publish.',
        })
        return
      }
      setPrepared({ key, preview, sessionIdentity, view, csrf })
    } catch (error) {
      setNotice({
        tone: 'error',
        text: failureText(
          error,
          'Could not prepare this target. Refresh and re-resolve before trying again.',
        ),
      })
    } finally {
      setBusy(false)
    }
  }

  async function publishPrepared(acks: readonly DeadlineAcknowledgement[]) {
    if (activePrepared === null || busy) return
    const { preview, csrf } = activePrepared
    if (
      preview.deadlineChallenge !== null &&
      (csrf === null || csrf !== readCSRFCookie(document.cookie))
    ) {
      setPrepared(null)
      setNotice({
        tone: 'error',
        text: 'The session changed. Review a fresh preview before trying again.',
      })
      return
    }
    if (Date.parse(preview.expiresAt) <= Date.now()) {
      setPrepared(null)
      setNotice({
        tone: 'error',
        text: 'This publication preview expired. Review a fresh preview before trying again.',
      })
      return
    }
    setBusy(true)
    try {
      if (preview.deadlineChallenge === null) await publish(preview.id, '')
      else await publishAcknowledged(preview.id, acks)
      setNotice({
        tone: 'info',
        text: 'Publication accepted. Delivery and installation are reported separately.',
      })
      setReadiness(await api.loadBootstrapReadiness())
    } catch (error) {
      const cause = error instanceof ConsoleAPIError ? error.cause : null
      const code = cause?.kind === 'http-status' ? cause.code : null
      setNotice({
        tone: 'error',
        text:
          code === 'cohort-preview-stale'
            ? 'This publication preview changed or expired. Review a fresh preview before trying again.'
            : code === 'cohort-targets-blocked'
              ? 'The server still blocks these targets. Review a fresh preview before trying again.'
              : failureText(
                  error,
                  'Publication was refused. Review a fresh preview before trying again.',
                ),
      })
    } finally {
      setPrepared(null)
      setBusy(false)
    }
  }

  const confirmed = confirming === null ? null : cohortOf(confirming)
  const confirmedHold = confirmed?.preview?.hold ?? null
  const selectedCohort = selected === null ? undefined : cohortOf(selected)
  const noticeLine =
    notice === null ? null : (
      <p role={notice.tone === 'error' ? 'alert' : 'status'}>{notice.text}</p>
    )

  return (
    <ListPage
      title="OS updates"
      description="Enforce the newest supported OS on Mac, iPhone and iPad at a device-local deadline."
      about={
        <p>
          Set a deadline a number of days after release or after saving the
          intent, whichever is later. Re-resolve to store targets. For each Mac,
          the highest-priority matching device group wins. Ties go to the lowest
          group ID. If no group matches, the enrolment role supplies the
          default. Publish iPhone and iPad targets here; Mac targets use{' '}
          <Link
            className="update-latest__link"
            to="/devices/groups/assignments"
          >
            Group assignments
          </Link>
          . iPhone and iPad need a supervised device enrolment, iOS or iPadOS 17
          or later, declarative management and a compatible release in Apple’s
          catalogue. Unsupervised devices and User Enrolment cannot be enforced
          here.
        </p>
      }
      filters={
        <FilterBar label="OS update cohorts filters">
          <Input
            type="search"
            aria-label="Search cohorts"
            placeholder="Search cohorts"
            className="w-36 max-w-full"
            value={search}
            onChange={(event) => setSearch(event.currentTarget.value)}
          />
          {view === null ? null : (
            <p className="update-latest__catalogue">
              Update catalogue:{' '}
              <Badge
                tone={view.catalogue.state === 'current' ? 'success' : 'warn'}
              >
                {view.catalogue.state}
              </Badge>{' '}
              {view.catalogue.fetchedAt !== null ? (
                <>
                  Fetched{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: view.catalogue.fetchedAt }}
                  />
                  .
                </>
              ) : (
                'No catalogue has been fetched.'
              )}
            </p>
          )}
        </FilterBar>
      }
      toolbarActions={
        <>
          <Button
            variant="secondary"
            disabled={loading || busy}
            onClick={() => {
              void load('reset')
              void api.loadBootstrapReadiness().then(setReadiness)
            }}
          >
            Refresh
          </Button>
          {mayPickGroup && view !== null ? (
            <Button
              variant="secondary"
              disabled={loading || busy}
              onClick={() => setPickingGroup(true)}
            >
              Add device group intent
            </Button>
          ) : null}
          {mayWrite && view !== null ? (
            <Button
              variant="secondary"
              disabled={busy || loading || view.catalogue.state !== 'current'}
              onClick={() => void resolve()}
            >
              Re-resolve now
            </Button>
          ) : null}
        </>
      }
    >
      {loading && view === null ? (
        <Skeleton label="Loading enforce-latest intents" />
      ) : null}
      {failed ? (
        <ErrorState
          message="The enforce-latest intents could not be loaded."
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : null}
      {selected === null ? noticeLine : null}
      {view !== null ? (
        <>
          {view.catalogue.state !== 'current' ? (
            <p>
              The catalogue is not current, so no target is resolved and
              re-resolution is refused until it is.
            </p>
          ) : null}
          {!view.complete ? (
            <p>
              This view is incomplete: at least one intent could not be
              resolved.
            </p>
          ) : null}
          <div className="update-latest__tables">
            <CohortsTable
              view={view}
              readiness={readiness}
              onReview={setSelected}
              search={search}
            />
            <MobileDeviceStatus
              readiness={readiness}
              canOpenEnrolment={canOpenEnrolment}
              canEnableDDM={mayWrite && canOpenEnrolment}
            />
          </div>
        </>
      ) : null}
      {view !== null && pickingGroup ? (
        <CreateDrawer
          open
          title="Choose a device group"
          onClose={() => setPickingGroup(false)}
        >
          <DeviceGroupPolicyPicker
            used={new Set(view.roles.map((cohort) => cohort.role))}
            onChoose={(group) => {
              setNewGroup(group)
              setSelected(group.role)
              setPickingGroup(false)
              setNotice(null)
            }}
          />
        </CreateDrawer>
      ) : null}
      {view !== null && selectedCohort !== undefined ? (
        <CreateDrawer
          open
          title={api.scopeLabel(selectedCohort.role, selectedCohort.groupName)}
          busy={selected === 'ios' && busy}
          onClose={() => {
            setPrepared(null)
            setSelected(null)
            setNewGroup(null)
          }}
        >
          {noticeLine}
          <CohortDetail
            key={selectedCohort.role}
            cohort={selectedCohort}
            names={
              selectedCohort.role === 'ios'
                ? new Map(
                    readiness?.mobileDevices.map((device) => [
                      device.id,
                      device.name,
                    ]),
                  )
                : canOpenEnrolment
                  ? names
                  : new Map()
            }
            readiness={
              readiness?.roles.find((item) => item.role === selectedCohort.role)
                ?.bootstrap ?? null
            }
            view={view}
            draft={drafts[selectedCohort.role] ?? draftOf(selectedCohort)}
            reason={reasons[selectedCohort.role] ?? ''}
            busy={busy || loading}
            mayWrite={mayWrite}
            mayAcknowledge={mayAcknowledge}
            onDraft={(draft) =>
              setDrafts((existing) => ({
                ...existing,
                [selectedCohort.role]: draft,
              }))
            }
            onReason={(value) =>
              setReasons((existing) => ({
                ...existing,
                [selectedCohort.role]: value,
              }))
            }
            onSave={(event) => void save(event, selectedCohort)}
            onAcknowledge={() => setConfirming(selectedCohort.role)}
            onReviewPublication={
              selectedCohort.role === 'ios' && mayWrite
                ? (key) => void reviewPublication(key)
                : undefined
            }
          />
          {activePrepared === null ? null : (
            <MobilePublicationConfirmation
              key={activePrepared.preview.id}
              target={activePrepared.key}
              preview={activePrepared.preview}
              reasonLimit={view.reasonUtf8Bytes}
              busy={busy}
              onCancel={() => setPrepared(null)}
              onConfirm={(acks) => void publishPrepared(acks)}
            />
          )}
          <ConfirmWithBlastRadius
            open={confirming !== null && confirmedHold !== null}
            title="Acknowledge deadline extension?"
            actionLabel="Acknowledge extension"
            object={{
              kind: 'Cohort',
              name:
                confirming === null
                  ? ''
                  : api.scopeLabel(confirming, confirmed?.groupName),
            }}
            blastRadius={
              confirmedHold === null
                ? ''
                : `Moves the accepted deadline for ${familyLabel(confirming ?? 'laptop')} ${confirmedHold.version} from ${deviceLocalTime(confirmedHold.beforeDeadline)} to ${deviceLocalTime(confirmedHold.afterDeadline)} (device-local). ${confirming === 'ios' ? 'Devices change only when the target is published from this panel.' : 'Devices change only when the target is published through Group assignments.'}`
            }
            impact={{
              kind: 'fleet-change',
              description:
                'The extension is re-checked against the current catalogue before it is stored, and refused if it changed.',
            }}
            busy={busy}
            onCancel={() => setConfirming(null)}
            onConfirm={() =>
              void (confirming === null ? undefined : acknowledge(confirming))
            }
          />
        </CreateDrawer>
      ) : null}
    </ListPage>
  )
}

function Target({
  update,
  label,
  cohortRole,
}: {
  readonly update: api.ResolvedUpdate
  readonly label: string
  readonly cohortRole: api.Scope
}) {
  return (
    <dl>
      <dt>{label}</dt>
      <dd>
        {familyLabel(cohortRole)} {update.productVersion}
        {update.targetBuildVersion !== null
          ? ` (build ${update.targetBuildVersion})`
          : update.builds.length > 0
            ? ` (builds ${update.builds.join(', ')})`
            : ''}
      </dd>
      <dt>Deadline (device-local)</dt>
      <dd>{deviceLocalTime(update.deadline)}</dd>
      <dt>Release posted</dt>
      <dd>
        {update.postingDate}, {update.releaseAgeDays} days ago; delay{' '}
        {update.delayDays} days from {update.anchorDate}
      </dd>
    </dl>
  )
}

function CohortDetail(props: {
  readonly cohort: api.Cohort
  readonly names: DeviceNames
  readonly readiness: api.BootstrapCounts | null
  readonly view: api.View
  readonly draft: Draft
  readonly reason: string
  readonly busy: boolean
  readonly mayWrite: boolean
  readonly mayAcknowledge: boolean
  readonly onDraft: (draft: Draft) => void
  readonly onReason: (value: string) => void
  readonly onSave: (event: FormEvent<HTMLFormElement>) => void
  readonly onAcknowledge: () => void
  readonly onReviewPublication: ((key: string) => void) | undefined
}) {
  const { cohort, view, draft, busy } = props
  const [submitAttempted, setSubmitAttempted] = useState(false)
  const label = api.scopeLabel(cohort.role, cohort.groupName)
  const preview = cohort.preview
  const reasonTooLong = reasonBytes(props.reason) > view.reasonUtf8Bytes
  const macTargetResolved =
    cohort.role !== 'ios' &&
    (cohort.accepted !== null || cohort.storedGroups.length > 0)
  const deadlineTimeError =
    draft.deadlineTime !== '' &&
    normaliseDeadlineTime(draft.deadlineTime) === null
      ? 'Enter a valid device-local deadline time (HH:MM or hh:mm:ss).'
      : submitAttempted && draft.deadlineTime.trim() === ''
        ? 'Choose a device-local deadline time. No default is applied.'
        : undefined
  const hardwareTargets = (
    <Table
      caption={`${label} hardware groups`}
      columns={groupColumns(props.names, cohort.role)}
      rows={cohort.groups}
      rowKey={(group) => group.key}
      layout="cards"
    />
  )
  return (
    <div>
      {cohort.error !== '' ? <p role="alert">{cohort.error}</p> : null}
      {cohort.accepted !== null ? (
        <Target
          update={cohort.accepted}
          label="Accepted target"
          cohortRole={cohort.role}
        />
      ) : (
        <p>No target accepted yet.</p>
      )}
      {cohort.intent === null ? (
        <p>No intent is set for this cohort.</p>
      ) : (
        <>
          <p>Saved intent: {intentText(cohort.intent)}.</p>
          {preview !== null ? (
            <p>
              <Badge tone={stateTones[preview.state]}>
                {stateLabels[preview.state]}
              </Badge>{' '}
              {preview.reason}
            </p>
          ) : null}
          {preview &&
          preview.candidate !== null &&
          preview.state !== 'resolved' ? (
            <Target
              update={preview.candidate}
              label="Would resolve to"
              cohortRole={cohort.role}
            />
          ) : null}
          {preview?.state === 'resolved' &&
          preview.effective !== null &&
          cohort.accepted?.deadline !== preview.effective.deadline ? (
            <Target
              update={preview.effective}
              label="Would resolve to"
              cohortRole={cohort.role}
            />
          ) : null}
        </>
      )}
      {preview?.state === 'held' && preview.hold !== null ? (
        <div role="group" aria-label={`${label} held extension`}>
          <p>
            The target would move the deadline for {familyLabel(cohort.role)}{' '}
            {preview.hold.version} from{' '}
            {deviceLocalTime(preview.hold.beforeDeadline)} to{' '}
            {deviceLocalTime(preview.hold.afterDeadline)}. The prior target
            stays until the exact extension is acknowledged.
          </p>
          {props.mayAcknowledge ? (
            <>
              <Field
                id={`update-latest-reason-${cohort.role}`}
                label={`${label} acknowledgement reason`}
                hint={`At most ${view.reasonUtf8Bytes} UTF-8 bytes, not characters. Only an owner or admin can acknowledge an extension; the server refuses anyone else.`}
                error={
                  reasonTooLong
                    ? `The reason is ${reasonBytes(props.reason)} bytes; the limit is ${view.reasonUtf8Bytes}.`
                    : undefined
                }
              >
                <textarea
                  value={props.reason}
                  disabled={busy}
                  onChange={(event) => props.onReason(event.target.value)}
                  rows={2}
                />
              </Field>
              <Button
                variant="secondary"
                disabled={busy || props.reason.trim() === '' || reasonTooLong}
                onClick={props.onAcknowledge}
              >
                Review and acknowledge
              </Button>
            </>
          ) : (
            <p>Only an owner or admin can acknowledge an extension.</p>
          )}
        </div>
      ) : null}
      {cohort.groups.length > 0 && preview?.state === 'grouped' ? (
        <div role="group" aria-label={`${label} hardware groups`}>
          <p>
            These devices need more than one enforcement. Each group below has
            its own target. Resolving the cohorts stores each group's target,
            which fixes its deadline. Storing a target does not publish it.
          </p>
          {hardwareTargets}
        </div>
      ) : cohort.groups.length > 0 ? (
        <details>
          <summary>Target preview details</summary>
          {hardwareTargets}
        </details>
      ) : null}
      {cohort.storedGroups.length > 0 ? (
        <div role="group" aria-label={`${label} stored group targets`}>
          <p>
            Stored hardware group targets. A stored deadline is never moved
            later except by an acknowledged extension, and a stored target is
            kept when its group has no devices.
          </p>
          <Table
            caption={`${label} stored group targets`}
            columns={storedGroupColumns(
              cohort.role,
              props.onReviewPublication,
              busy || !view.complete || view.catalogue.state !== 'current',
            )}
            rows={cohort.storedGroups}
            rowKey={(stored) => stored.key}
            layout="cards"
          />
        </div>
      ) : null}
      {macTargetResolved ? (
        <p>
          Next step: resolving stores the target here without sending it to
          devices. Publish this target from{' '}
          <Link
            className="update-latest__link"
            to="/devices/groups/assignments"
          >
            Group assignments
          </Link>
          .
        </p>
      ) : null}
      {cohort.heldDevices.length > 0 ? (
        <div role="group" aria-label={`${label} devices without a target`}>
          <p>
            {cohort.heldDevices.length} device
            {cohort.heldDevices.length === 1 ? ' has' : 's have'} no target and
            receive no enforcement from this feature:
          </p>
          <HeldDevicesTable devices={cohort.heldDevices} names={props.names} />
        </div>
      ) : null}
      {cohort.role === 'ios' ? null : props.readiness === null ? (
        <p>Bootstrap-token readiness is unavailable.</p>
      ) : (
        <p>
          Bootstrap-token readiness: {props.readiness.escrowed} escrowed and{' '}
          {props.readiness.notRequired} not required (ready);{' '}
          {props.readiness.missing} missing and {props.readiness.unknown}{' '}
          unknown may need a person to approve the update.
        </p>
      )}
      {props.mayWrite ? (
        <form
          aria-label={`${label} intent`}
          noValidate
          onSubmit={(event) => {
            setSubmitAttempted(true)
            props.onSave(event)
          }}
        >
          {draft.groupPriority !== undefined ? (
            <Field
              id={`update-latest-priority-${cohort.role}`}
              label="Group priority"
              hint="Highest number wins. Zero deactivates the intent without deleting prior targets. After a move, withdraw the old target through its publication before publishing the new one."
            >
              <input
                inputMode="numeric"
                value={draft.groupPriority}
                disabled={busy}
                required
                onChange={(event) =>
                  props.onDraft({ ...draft, groupPriority: event.target.value })
                }
              />
            </Field>
          ) : null}
          <Field
            id={`update-latest-delay-${cohort.role}`}
            label={`${label} delay (days)`}
            hint={`0 to ${view.maximumDelayDays}. Counted from the release posting date or the day the intent was set, whichever is later.`}
          >
            <input
              inputMode="numeric"
              value={draft.delayDays}
              disabled={busy}
              onChange={(event) =>
                props.onDraft({ ...draft, delayDays: event.target.value })
              }
              required
            />
          </Field>
          <Field
            id={`update-latest-time-${cohort.role}`}
            label={`${label} deadline time`}
            hint="Device-local time (sent as hh:mm:ss). No default is applied."
            error={deadlineTimeError}
          >
            <input
              type="time"
              value={draft.deadlineTime}
              disabled={busy}
              onChange={(event) =>
                props.onDraft({ ...draft, deadlineTime: event.target.value })
              }
              required
            />
          </Field>
          <Field
            id={`update-latest-major-upgrades-${cohort.role}`}
            label={`${label} major upgrades`}
            hint="Exclude keeps to the cohort's current major version."
          >
            <NativeSelect
              value={draft.majorUpgrades}
              disabled={busy}
              onChange={(event) =>
                props.onDraft({
                  ...draft,
                  majorUpgrades: event.target.value as api.MajorUpgrades,
                })
              }
            >
              {view.majorUpgrades.map((mode) => (
                <option key={mode} value={mode}>
                  {mode === 'exclude' ? 'Exclude' : 'Include'}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Button type="submit" disabled={busy}>
            Save {label.toLowerCase()} intent
          </Button>
        </form>
      ) : null}
    </div>
  )
}
