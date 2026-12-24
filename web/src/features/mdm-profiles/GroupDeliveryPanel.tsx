import { useEffect, useRef, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { ProfileDeliveryIssueControl } from './ProfileDeliveryIssueControl'
import { profileRejectionMessages } from './profile-refusal'
import {
  Button,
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
import { shortIdentifier } from '../fleet-groups/group-model'
import {
  listGroupAssignmentMembers,
  listGroupAssignments,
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
export function GroupDeliveryPanel({
  reloadKey,
  names,
}: {
  readonly names: ReadonlyMap<string, string> | undefined
  readonly reloadKey: number
}) {
  const [assignments, setAssignments] = useState<
    readonly GroupAssignmentSummary[]
  >([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [problem, setProblem] = useState('')
  const [opened, setOpened] = useState<GroupAssignmentSummary | null>(null)
  const [retryKey, setRetryKey] = useState(0)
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
        const page = await listGroupAssignments(null)
        if (!active) return
        setAssignments(page.items)
        setNextCursor(page.nextCursor)
        setProblem('')
      } catch (caught) {
        if (active) setProblem(groupAssignmentsProblem(caught))
      }
    })()
    return () => {
      active = false
    }
  }, [reloadKey, retryKey])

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
      render: (row) => row.displayName,
    },
    { key: 'groupName', header: 'Group', render: (row) => row.groupName },
    {
      key: 'ownership',
      header: 'Ownership',
      render: (row) => <OwnershipBadge ownership={row.assignment.ownership} />,
    },
    {
      key: 'delivery',
      header: 'Delivery',
      render: (row) => (
        <Button
          variant="secondary"
          size="sm"
          onClick={() => setOpened(row.assignment)}
        >
          View delivery<span className="sr-only"> for {row.displayName}</span>
        </Button>
      ),
    },
  ]
  return (
    <>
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
        empty={groupAssignmentsEmptyText(problem)}
      />
      {nextCursor !== null ? (
        <Button
          variant="secondary"
          onClick={() => void loadMore(nextCursor, assignments)}
        >
          Load more assignments
        </Button>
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
    </>
  )
}

function GroupDeliveryTable({
  assignment,
  names,
}: {
  readonly names: ReadonlyMap<string, string> | undefined
  readonly assignment: GroupAssignmentSummary
}) {
  const { hasCapability } = useCapabilities()
  const [members, setMembers] = useState<readonly GroupAssignmentMember[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [problem, setProblem] = useState('')

  const assignmentId = assignment.assignmentId
  const loadMore = async (
    cursor: string,
    previous: readonly GroupAssignmentMember[],
  ) => {
    try {
      const page = await listGroupAssignmentMembers(assignmentId, cursor)
      setMembers([...previous, ...page.items])
      setNextCursor(page.nextCursor)
      setProblem('')
    } catch {
      setProblem('The group delivery table could not be loaded.')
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
  }, [assignmentId])

  const rows: readonly MemberRow[] = members.map((member) => ({
    id: member.enrolmentId,
    member,
    device:
      member.deviceName ??
      names?.get(member.enrolmentId) ??
      `Unknown device (enrolment ${shortIdentifier(member.enrolmentId)})`,
    membership: member.membership,
    state: member.state,
  }))
  const columns: readonly TableColumn<MemberRow>[] = [
    {
      key: 'device',
      header: 'Device',
      primary: true,
      render: (row) => (
        <>
          {row.device}
          {row.member.deviceName === null ? (
            <details>
              <summary>Identifier</summary>
              <IdentifierCopy
                value={row.member.enrolmentId}
                label="enrolment identifier"
              />
            </details>
          ) : null}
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
            mayRetry={hasCapability('operations.create')}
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
      {problem !== '' ? <p>{problem}</p> : null}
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
      {nextCursor !== null ? (
        <Button
          variant="secondary"
          onClick={() => void loadMore(nextCursor, members)}
        >
          Load more devices
        </Button>
      ) : null}
    </section>
  )
}
