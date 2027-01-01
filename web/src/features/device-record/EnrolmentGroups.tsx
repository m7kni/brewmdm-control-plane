import { useEffect, useId, useState } from 'react'
import { Link } from 'react-router'
import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import type { MDMFleetEnrolment } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  Field,
  Panel,
} from '../../components'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import {
  hasEnrolmentMembers,
  loadGroupMembership,
  type GroupMembership,
} from '../fleet/all-devices-sources'
import {
  createDeviceGroupsAPI,
  type DeviceGroup,
  type DeviceGroupsAPI,
} from '../fleet/device-groups-api'
import { groupRevisionSaveFailureMessage } from '../fleet/device-groups-panel'
import { useAppRemovalReview } from '../fleet/group-app-removals'
import {
  editableStaticGroup,
  groupRevisionInput,
  groupRosterInput,
  groupRosterKeys,
  mdmRosterKey,
} from '../fleet/group-roster'

const groupsAPI = createDeviceGroupsAPI()

type Read = 'loading' | 'failed' | GroupMembership

type MembershipChange = { readonly group: DeviceGroup; readonly add: boolean }

// Revise the current static roster, not the list snapshot. The expected
// revision prevents a concurrent edit from being overwritten. `review` can stop
// a removal before it is sent; the answer is then false.
export async function changeEnrolmentMembership(
  api: Pick<DeviceGroupsAPI, 'read' | 'revise'>,
  id: string,
  enrolmentId: string,
  add: boolean,
  review: ReturnType<typeof useAppRemovalReview>['review'],
): Promise<string | null | false> {
  const { group, revision } = await api.read(id)
  if (!editableStaticGroup(group)) return null
  const roster = new Set(groupRosterKeys(revision))
  const key = mdmRosterKey(enrolmentId)
  if (roster.has(key) === add) return null
  if (add) roster.add(key)
  else roster.delete(key)
  const keys = [...roster]
  if (!add && !(await review(group, groupRosterInput(keys)))) return false
  const result = await api.revise(
    id,
    groupRevisionInput(group, revision, keys),
    crypto.randomUUID(),
  )
  return result.group.name
}

export function EnrolmentGroups({
  detail,
  deviceName,
  readOnly = false,
}: {
  readonly detail: MDMFleetEnrolment
  readonly deviceName: string
  readonly readOnly?: boolean
}) {
  const { hasCapability, deviceGroupScoped, sessionIdentity } =
    useCapabilities()
  const [session, setSession] = useState({
    identity: sessionIdentity,
    revision: 0,
  })
  if (session.identity !== sessionIdentity) {
    setSession({ identity: sessionIdentity, revision: session.revision + 1 })
    return null
  }
  if (!hasCapability('device-groups.read')) return null
  const canManage =
    !readOnly &&
    !deviceGroupScoped &&
    hasCapability('device-groups.manage', 'fleet') &&
    detail.state === 'active' &&
    detail.correlation !== 'verified'
  return (
    <>
      {detail.correlation === 'high' ? (
        <p>
          This Mac has a suggested link. It joins the agent’s groups when an
          Owner or Admin confirms the link on the device record.
        </p>
      ) : null}
      <GroupMembershipRead
        key={`${session.revision}:${detail.enrolmentId}`}
        enrolmentId={detail.enrolmentId}
        deviceName={deviceName}
        canManage={canManage}
      />
    </>
  )
}

function GroupMembershipRead({
  enrolmentId,
  deviceName,
  canManage,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly canManage: boolean
}) {
  const canOpenGroup = consoleLinkVisible(
    'fleet-group-detail',
    useCapabilities(),
  )
  const [read, setRead] = useState<Read>('loading')
  const [attempt, setAttempt] = useState(0)
  const [selected, setSelected] = useState('')
  const [change, setChange] = useState<MembershipChange | null>(null)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<{
    text: string
    error?: boolean
  } | null>(null)
  const pickerId = useId()
  const removals = useAppRemovalReview(groupsAPI)
  useEffect(() => {
    let active = true
    void loadGroupMembership(groupsAPI, hasEnrolmentMembers).then(
      (result) => {
        if (active) setRead(result)
      },
      () => {
        if (active) setRead('failed')
      },
    )
    return () => {
      active = false
    }
  }, [attempt])
  const refresh = () => {
    setRead('loading')
    setAttempt((value) => value + 1)
  }
  const known = typeof read === 'object' ? read : null
  const memberIds = new Set(
    known?.byEnrolment.get(enrolmentId)?.map(({ id }) => id),
  )
  const memberships =
    known?.groups.filter((group) => memberIds.has(group.id)) ?? []
  const available =
    known?.groups.filter(
      (group) => editableStaticGroup(group) && !memberIds.has(group.id),
    ) ?? []
  const selectedGroup = available.find((group) => group.id === selected)

  async function confirm() {
    if (change === null || !canManage || busy) return
    setBusy(true)
    setNotice(null)
    try {
      const name = await changeEnrolmentMembership(
        groupsAPI,
        change.group.id,
        enrolmentId,
        change.add,
        removals.review,
      )
      if (name === false) return
      setNotice({
        text:
          name === null
            ? 'The current group no longer needs or allows this change. Nothing was saved.'
            : change.add
              ? `Added to ${name}.`
              : `Removed from ${name}.`,
      })
    } catch (error) {
      setNotice({ text: groupRevisionSaveFailureMessage(error), error: true })
    } finally {
      setBusy(false)
      setChange(null)
      setSelected('')
      refresh()
    }
  }

  return (
    <Panel>
      <h2>Groups</h2>
      {notice === null ? null : (
        <p role={notice.error ? 'alert' : 'status'}>{notice.text}</p>
      )}
      {read === 'loading' ? (
        <p role="status">Loading group memberships…</p>
      ) : null}
      {read === 'failed' ? (
        <div className="device-record__control-row">
          <p role="alert">Group memberships could not be loaded.</p>
          <Button variant="secondary" onClick={refresh}>
            Retry
          </Button>
        </div>
      ) : null}
      {known?.truncated ? (
        <p>Only part of the group list was read. More memberships may exist.</p>
      ) : null}
      {known !== null && memberships.length === 0 && !known.truncated ? (
        <p>This enrolment is not in any groups.</p>
      ) : null}
      {memberships.length === 0 ? null : (
        <ul className="device-record__group-list">
          {memberships.map((group) => (
            <li key={group.id} className="device-record__control-row">
              {canOpenGroup ? (
                <Link
                  to={consoleHref('fleet-group-detail', { groupId: group.id })}
                >
                  {group.name}
                </Link>
              ) : (
                <span>{group.name}</span>
              )}
              <Badge tone="neutral">
                {group.kind === 'static' ? 'Static' : 'Dynamic'}
              </Badge>
              {canManage && editableStaticGroup(group) ? (
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={busy}
                  onClick={() => setChange({ group, add: false })}
                >
                  Remove from {group.name}
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {canManage && available.length > 0 ? (
        <div className="device-record__control-row">
          <Field id={pickerId} label="Static group">
            <NativeSelect
              value={selected}
              disabled={busy}
              onChange={(event) => setSelected(event.target.value)}
            >
              <NativeSelectOption value="">Choose a group</NativeSelectOption>
              {available.map((group) => (
                <NativeSelectOption key={group.id} value={group.id}>
                  {group.name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
          <Button
            variant="secondary"
            disabled={selectedGroup === undefined || busy}
            onClick={() => {
              if (selectedGroup !== undefined)
                setChange({ group: selectedGroup, add: true })
            }}
          >
            Add to group
          </Button>
        </div>
      ) : null}
      {removals.dialog}
      {canManage && change !== null && removals.dialog === null ? (
        <ConfirmWithBlastRadius
          open
          title={
            change.add ? 'Add device to group?' : 'Remove device from group?'
          }
          actionLabel={change.add ? 'Add to group' : 'Remove from group'}
          object={{ kind: 'Static group', name: change.group.name }}
          blastRadius={`Changes membership for ${deviceName} only.`}
          impact={{
            kind: 'fleet-change',
            description:
              'Group assignments and policies may change for this device.',
          }}
          busy={busy}
          onCancel={() => {
            if (!busy) setChange(null)
          }}
          onConfirm={() => void confirm()}
        >
          {removals.checking}
        </ConfirmWithBlastRadius>
      ) : null}
    </Panel>
  )
}
