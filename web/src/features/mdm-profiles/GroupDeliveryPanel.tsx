import { useEffect, useRef, useState } from 'react'
import { Link, useInRouterContext, useSearchParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { ProfileDeliveryIssueControl } from './ProfileDeliveryIssueControl'
import { profileRejectionMessages } from './profile-refusal'
import {
  Button,
  ConfirmWithBlastRadius,
  Dialog,
  IdentifierCopy,
  Table,
  type TableColumn,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { OwnershipBadge, OwnershipSummary } from '../code-ownership/ownership'
import { OwnershipSuspension } from '../code-ownership/suspension'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import {
  assignedItemPath,
  enrolmentPath,
  groupDetailPath,
  shortIdentifier,
  standingGroupAssignmentsAnchor,
} from '../fleet-groups/group-model'
import {
  listGroupAssignmentMembers,
  listGroupAssignments,
  retractStandingGroupAssignment,
  type GroupAssignmentMember,
  type GroupAssignmentSummary,
} from './mdm-profiles-api'

type AssignmentRow = {
  readonly id: string
  readonly assignment: GroupAssignmentSummary
  readonly displayName: string
  readonly groupName: string
  readonly ownership: string
  readonly delivery: string
}

type MemberRow = {
  readonly id: string
  readonly member: GroupAssignmentMember
  readonly device: string
  readonly membership: string
  readonly state: string
}

function deliveryState(state: string): string {
  switch (state) {
    case 'evaluation_pending':
      return 'Waiting for evaluation'
    case 'imperative_install_pending':
    case 'declarative_apply_pending':
      return 'Installation pending'
    case 'imperative_remove_pending':
    case 'declarative_withdrawal_pending':
      return 'Removal pending'
    case 'removal_verification_pending':
    case 'declarative_withdrawal_observation_pending':
      return 'Waiting for removal confirmation'
    case 'effective':
      return 'Effective'
    case 'absent':
      return 'Not installed'
    case '':
      return 'Unknown'
    default:
      return (
        state.charAt(0).toUpperCase() + state.slice(1).replace(/[_-]/gu, ' ')
      )
  }
}

function canUnassign(assignment: GroupAssignmentSummary): boolean {
  return (
    assignment.published === false &&
    assignment.ownership?.state !== 'code-owned'
  )
}

// A failed read names its cause, so the operator can act on it.
export function groupAssignmentsProblem(caught: unknown): string {
  const base = 'The group assignments could not be loaded.'
  return caught instanceof ConsoleAPIError
    ? `${base} ${consoleAPIErrorMessage(caught)}`
    : base
}

// An unread list is not an empty one: the table must not say none exist.
export function groupAssignmentsEmptyText(problem: string): string {
  return problem === ''
    ? 'No standing group profile assignments. Import a profile for a group to create one.'
    : 'The standing group assignments are unavailable until the read succeeds.'
}

// Standing group assignments as a table; each opens its members with the
// latest delivery state. Both reads are bounded pages read on load, so a
// reload keeps the table; reloadKey re-reads after an import.
type PanelProps = {
  readonly names: ReadonlyMap<string, string> | undefined
  readonly reloadKey: number
}

export function GroupDeliveryPanel(props: PanelProps) {
  const inRouter = useInRouterContext()
  return inRouter ? (
    <RoutedGroupDeliveryPanel {...props} />
  ) : (
    <AssignmentTable {...props} />
  )
}

function RoutedGroupDeliveryPanel(props: PanelProps) {
  const [search] = useSearchParams()
  const assignment = search.get('assignment')
  return (
    <AssignmentTable
      key={assignment}
      {...props}
      assignmentFilter={assignment}
    />
  )
}

function AssignmentTable({
  reloadKey,
  names,
  assignmentFilter = null,
}: PanelProps & {
  readonly assignmentFilter?: string | null
}) {
  const [assignments, setAssignments] = useState<
    readonly GroupAssignmentSummary[]
  >([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [problem, setProblem] = useState('')
  const [opened, setOpened] = useState<GroupAssignmentSummary | null>(null)
  const [retryKey, setRetryKey] = useState(0)
  const section = useRef<HTMLElement>(null)
  useEffect(() => {
    if (window.location.hash === `#${standingGroupAssignmentsAnchor}`)
      section.current?.scrollIntoView({ block: 'start' })
  }, [])
  const session = useCapabilities()
  const mayUnassign = session.hasCapability('operations.create')
  const [confirmation, setConfirmation] = useState<{
    readonly assignment: GroupAssignmentSummary
    readonly key: string
    readonly session: object
  } | null>(null)
  const [saving, setSaving] = useState(false)
  const [refusal, setRefusal] = useState('')
  const [changed, setChanged] = useState(false)
  const [result, setResult] = useState('')
  const confirmedRow =
    confirmation !== null && confirmation.session === session.sessionIdentity
      ? assignments.find(
          (row) => row.assignmentId === confirmation.assignment.assignmentId,
        )
      : undefined
  const mayConfirm =
    mayUnassign &&
    confirmedRow !== undefined &&
    confirmation?.assignment.currentRevision === confirmedRow.currentRevision &&
    canUnassign(confirmedRow) &&
    !changed
  // Bumped whenever the list is reset, so a Load more read begun before the
  // reset cannot write over the fresh list.
  const generation = useRef(0)

  const loadMore = async (
    cursor: string,
    previous: readonly GroupAssignmentSummary[],
  ) => {
    const mine = generation.current
    try {
      const page = await listGroupAssignments(cursor)
      if (generation.current !== mine) return
      setAssignments([...previous, ...page.items])
      setNextCursor(page.nextCursor)
      setProblem('')
    } catch (caught) {
      if (generation.current === mine)
        setProblem(groupAssignmentsProblem(caught))
    }
  }

  useEffect(() => {
    generation.current++
    let active = true
    void (async () => {
      try {
        const page = await listGroupAssignments(null, assignmentFilter)
        if (!active) return
        setAssignments(page.items)
        setNextCursor(page.nextCursor)
        setProblem('')
      } catch (caught) {
        if (active) setProblem(groupAssignmentsProblem(caught))
      } finally {
        if (active) setLoaded(true)
      }
    })()
    return () => {
      active = false
    }
  }, [reloadKey, retryKey, assignmentFilter, session.sessionIdentity])

  const unassign = async () => {
    if (confirmation === null || !mayConfirm || saving) return
    const { assignment, key } = confirmation
    setSaving(true)
    setRefusal('')
    try {
      await retractStandingGroupAssignment(
        assignment.assignmentId,
        assignment.currentRevision,
        key,
      )
      generation.current++
      setAssignments((current) =>
        current.filter((row) => row.assignmentId !== assignment.assignmentId),
      )
      setConfirmation(null)
      setResult(
        `Unassigned ${assignment.displayName} from ${assignment.groupName}.`,
      )
      setRetryKey((value) => value + 1)
    } catch (error) {
      if (
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'http-status' &&
        !error.cause.retryable
      ) {
        const { code, detail } = error.cause
        setChanged(true)
        setRetryKey((value) => value + 1)
        setRefusal(
          code === 'code-owned'
            ? 'This assignment is managed in Git.'
            : detail === 'stale-assignment-revision'
              ? 'This assignment changed. Close and review the updated assignment before trying again.'
              : `The assignment could not be unassigned. ${consoleAPIErrorMessage(error, 'write')}`,
        )
      } else {
        setRefusal(
          'The result could not be confirmed. Try the same unassignment again.',
        )
      }
    } finally {
      setSaving(false)
    }
  }

  const rows: readonly AssignmentRow[] = assignments.map((assignment) => ({
    id: assignment.assignmentId,
    assignment,
    displayName: assignment.displayName,
    groupName: assignment.groupName,
    ownership: '',
    delivery: '',
  }))
  const columns: readonly TableColumn<AssignmentRow>[] = [
    {
      key: 'displayName',
      header: 'Profile',
      primary: true,
      render: (row) => {
        const href =
          row.assignment.profileId !== undefined &&
          consoleLinkVisible('mdm-configuration-detail', session)
            ? consoleHref('mdm-configuration-detail', {
                family: 'profile',
                configurationId: row.assignment.profileId,
              })
            : assignmentFilter !== null
              ? null
              : assignedItemPath('profile-layer', row.assignment.assignmentId)
        return href === null ? (
          row.displayName
        ) : (
          <Link className="ui-inline-link" to={href}>
            {row.displayName}
          </Link>
        )
      },
    },
    {
      key: 'groupName',
      header: 'Group',
      render: (row) =>
        consoleLinkVisible('fleet-group-detail', session) ? (
          <Link
            className="ui-inline-link"
            to={groupDetailPath(row.assignment.groupId)}
          >
            {row.groupName}
          </Link>
        ) : (
          row.groupName
        ),
    },
    {
      key: 'ownership',
      header: 'Ownership',
      render: (row) => <OwnershipBadge ownership={row.assignment.ownership} />,
    },
    {
      key: 'delivery',
      header: 'Delivery',
      render: (row) => (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => setOpened(row.assignment)}
          >
            View delivery<span className="sr-only"> for {row.displayName}</span>
          </Button>
          {row.assignment.published ? (
            <span>Managed by its group publication</span>
          ) : null}
          {mayUnassign && canUnassign(row.assignment) ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setChanged(false)
                setRefusal('')
                setResult('')
                setConfirmation({
                  assignment: row.assignment,
                  key: crypto.randomUUID(),
                  session: session.sessionIdentity,
                })
              }}
            >
              Unassign<span className="sr-only"> from {row.groupName}</span>
            </Button>
          ) : null}
        </div>
      ),
    },
  ]
  return (
    <section
      ref={section}
      id={standingGroupAssignmentsAnchor}
      aria-label="Standing group assignments"
    >
      {assignmentFilter !== null ? (
        <p>
          <Link
            className="ui-inline-link"
            to={`${consoleHref('mdm-profiles')}#${standingGroupAssignmentsAnchor}`}
          >
            Show all standing group assignments
          </Link>
        </p>
      ) : null}
      {result !== '' ? <p role="status">{result}</p> : null}
      {problem !== '' ? (
        <p role="alert">
          {problem}{' '}
          <Button
            variant="secondary"
            size="sm"
            onClick={() => setRetryKey((value) => value + 1)}
          >
            Try again
          </Button>
        </p>
      ) : null}
      <Table
        caption="Group assignments"
        columns={columns}
        rows={rows}
        rowKey={(row) => row.id}
        empty={
          !loaded
            ? 'Loading standing group assignments…'
            : assignmentFilter !== null && problem === ''
              ? 'This standing assignment is no longer available.'
              : groupAssignmentsEmptyText(problem)
        }
      />
      {nextCursor !== null ? (
        <Button
          variant="secondary"
          onClick={() => void loadMore(nextCursor, assignments)}
        >
          Load more assignments
        </Button>
      ) : null}
      {confirmation !== null &&
      confirmation.session === session.sessionIdentity ? (
        <ConfirmWithBlastRadius
          open
          title="Unassign from group"
          actionLabel="Confirm unassignment"
          object={{
            kind: 'Profile',
            name: confirmation.assignment.displayName,
          }}
          blastRadius={`This standing assignment to ${confirmation.assignment.groupName} only. Other assignments and the saved profile are kept.`}
          impact={{
            kind: 'fleet-change',
            description:
              'Devices will stop receiving this assignment. Removal on devices may take time.',
          }}
          busy={saving}
          confirmDisabled={!mayConfirm}
          onCancel={() => setConfirmation(null)}
          onConfirm={() => void unassign()}
        >
          {refusal !== '' ? <p role="alert">{refusal}</p> : null}
        </ConfirmWithBlastRadius>
      ) : null}
      <Dialog
        open={opened !== null}
        title={
          opened === null
            ? 'Group delivery'
            : `Group delivery: ${opened.displayName} for ${opened.groupName}`
        }
        onClose={() => setOpened(null)}
        actions={
          <Button variant="secondary" onClick={() => setOpened(null)}>
            Close
          </Button>
        }
      >
        {opened === null ? null : (
          <>
            <details>
              <summary>Assignment identifier</summary>
              <IdentifierCopy
                value={opened.assignmentId}
                label="assignment identifier"
              />
            </details>
            {opened.ownership === null ? null : (
              <>
                <OwnershipSummary ownership={opened.ownership} />
                <OwnershipSuspension
                  key={opened.assignmentId}
                  resourceClass="profile_assignment"
                  resourceId={opened.assignmentId}
                  ownership={opened.ownership}
                  onSuspended={(ownership) => {
                    setOpened({ ...opened, ownership })
                    setAssignments((current) =>
                      current.map((item) =>
                        item.assignmentId === opened.assignmentId
                          ? { ...item, ownership }
                          : item,
                      ),
                    )
                  }}
                />
              </>
            )}
            <GroupDeliveryTable
              key={opened.assignmentId}
              assignment={opened}
              names={names}
            />
          </>
        )}
      </Dialog>
    </section>
  )
}

function GroupDeliveryTable({
  assignment,
  names,
}: {
  readonly names: ReadonlyMap<string, string> | undefined
  readonly assignment: GroupAssignmentSummary
}) {
  const session = useCapabilities()
  const [members, setMembers] = useState<readonly GroupAssignmentMember[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [readingMore, setReadingMore] = useState(false)
  const [problem, setProblem] = useState('')
  const [retryKey, setRetryKey] = useState(0)

  const assignmentId = assignment.assignmentId
  const loadMore = async (
    cursor: string,
    previous: readonly GroupAssignmentMember[],
  ) => {
    if (readingMore) return
    setReadingMore(true)
    try {
      const page = await listGroupAssignmentMembers(assignmentId, cursor)
      setMembers([...previous, ...page.items])
      setNextCursor(page.nextCursor)
      setProblem('')
    } catch {
      setProblem('The group delivery table could not be loaded.')
    } finally {
      setReadingMore(false)
    }
  }

  useEffect(() => {
    let active = true
    void (async () => {
      try {
        const page = await listGroupAssignmentMembers(assignmentId, null)
        if (!active) return
        setMembers(page.items)
        setNextCursor(page.nextCursor)
        setProblem('')
      } catch {
        if (active) setProblem('The group delivery table could not be loaded.')
      } finally {
        if (active) setLoaded(true)
      }
    })()
    return () => {
      active = false
    }
  }, [assignmentId, retryKey])

  const rows: readonly MemberRow[] = members.map((member) => ({
    id: member.enrolmentId,
    member,
    device:
      member.deviceName ??
      names?.get(member.enrolmentId) ??
      `Unknown device (enrolment ${shortIdentifier(member.enrolmentId)})`,
    membership:
      member.membership === 'member' ? 'Current member' : 'Removed member',
    state: deliveryState(member.state),
  }))
  const columns: readonly TableColumn<MemberRow>[] = [
    {
      key: 'device',
      header: 'Device',
      primary: true,
      render: (row) => (
        <>
          {consoleLinkVisible('mdm-enrolment-detail', session) ? (
            <Link
              className="ui-inline-link"
              to={enrolmentPath(row.member.enrolmentId)}
            >
              {row.device}
            </Link>
          ) : (
            row.device
          )}
          <details>
            <summary>Enrolment identifier</summary>
            <IdentifierCopy
              value={row.member.enrolmentId}
              label="enrolment identifier"
            />
          </details>
        </>
      ),
    },
    { key: 'membership', header: 'Membership', render: (r) => r.membership },
    {
      key: 'state',
      header: 'Delivery state',
      render: (row) => {
        if (row.member.rejectionReason)
          return profileRejectionMessages[row.member.rejectionReason]
        if (row.member.issue === undefined) return row.state
        return (
          <ProfileDeliveryIssueControl
            key={`${row.member.issue.failedCommandUuid}:${row.member.issue.state}`}
            enrolmentId={row.member.enrolmentId}
            issue={row.member.issue}
            mayRetry={session.hasCapability('operations.create')}
          />
        )
      },
    },
  ]
  return (
    <section>
      <p className="m-0 text-sm text-ink-muted">
        Devices in {assignment.groupName} with the latest delivery state of this
        standing assignment. Former members are marked removed.
      </p>
      {problem !== '' ? (
        <p role="alert">
          {problem}{' '}
          <Button
            variant="secondary"
            size="sm"
            disabled={readingMore}
            onClick={() => {
              if (nextCursor === null) {
                setProblem('')
                setLoaded(false)
                setRetryKey((value) => value + 1)
              } else void loadMore(nextCursor, members)
            }}
          >
            Try again
          </Button>
        </p>
      ) : !loaded ? (
        <p role="status">Loading group delivery…</p>
      ) : null}
      {loaded && members.length === 0 && problem === '' ? (
        <p>No devices have been reached yet.</p>
      ) : null}
      {members.length > 0 ? (
        <Table
          caption={`Group delivery ${assignment.displayName}`}
          columns={columns}
          rows={rows}
          rowKey={(row) => row.id}
        />
      ) : null}
      {nextCursor !== null && problem === '' ? (
        <Button
          variant="secondary"
          disabled={readingMore}
          onClick={() => void loadMore(nextCursor, members)}
        >
          Load more devices
        </Button>
      ) : null}
    </section>
  )
}
