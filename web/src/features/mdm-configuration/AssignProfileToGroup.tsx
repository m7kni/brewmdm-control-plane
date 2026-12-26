import { NativeSelect } from '@m7kni/ui'
import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, CreateDialog, Field, IdentifierCopy } from '../../components'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { createDeviceGroupsAPI } from '../fleet/device-groups-api'
import {
  loadGroupDirectory,
  type GroupDirectory,
} from '../library-assignments/group-directory'
import {
  assignStoredProfileToGroup,
  previewGroupProfile,
  type GroupProfilePreview,
} from '../mdm-profiles/mdm-profiles-api'

type Props = {
  readonly profileId: string
  readonly name: string
  readonly revision?: number
  readonly onSaved?: () => void
}

export function useCanAssignProfileToGroup() {
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  return (
    !deviceGroupScoped &&
    hasCapability('fleet.read') &&
    hasCapability('operations.create') &&
    hasCapability('operations.read') &&
    hasCapability('device-groups.read')
  )
}

export function AssignProfileToGroup(props: Props) {
  if (!useCanAssignProfileToGroup()) return null
  return <GroupAssignment key={props.profileId} {...props} />
}

function GroupAssignment({ profileId, name, revision, onSaved }: Props) {
  const [open, setOpen] = useState(false)
  const [saved, setSaved] = useState('')
  return (
    <>
      <Button variant="secondary" onClick={() => setOpen(true)}>
        Assign to a group
      </Button>
      {saved !== '' ? (
        <p role="status">
          Assigned to {saved}. Check Delivery evidence after the devices contact
          the server.
        </p>
      ) : null}
      {open ? (
        <AssignmentDialog
          profileId={profileId}
          name={name}
          revision={revision}
          onClose={() => setOpen(false)}
          onAssigned={(group) => {
            setSaved(group)
            setOpen(false)
            onSaved?.()
          }}
        />
      ) : null}
    </>
  )
}

type Preview = {
  readonly counts: GroupProfilePreview
  readonly priority: number | null
  readonly setInGit: boolean
  readonly key: string
}
const groups = createDeviceGroupsAPI()

function AssignmentDialog({
  profileId,
  name,
  revision,
  onClose,
  onAssigned,
}: Props & {
  readonly onClose: () => void
  readonly onAssigned: (name: string) => void
}) {
  const [directory, setDirectory] = useState<GroupDirectory | 'failed'>()
  const [directoryAttempt, setDirectoryAttempt] = useState(0)
  const [groupId, setGroupId] = useState('')
  const [preview, setPreview] = useState<Preview>()
  const [error, setError] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [attempt, setAttempt] = useState(0)
  const selected =
    directory === 'failed'
      ? undefined
      : directory?.groups.find((group) => group.id === groupId)
  useEffect(() => {
    let active = true
    loadGroupDirectory(groups, 'static').then(
      (value) => {
        if (active) setDirectory(value)
      },
      () => {
        if (active) setDirectory('failed')
      },
    )
    return () => {
      active = false
    }
  }, [directoryAttempt])
  useEffect(() => {
    if (!groupId) return
    let active = true
    Promise.all([
      groups.readLayerPriority(groupId),
      previewGroupProfile(profileId, groupId),
    ]).then(
      ([priority, counts]) => {
        if (active)
          setPreview({
            priority: priority.priority,
            setInGit: priority.setInGit,
            counts,
            key: crypto.randomUUID(),
          })
      },
      () => {
        if (active)
          setError(
            'Could not preview this profile. Check that the group is static and the profile can be assigned, then try again.',
          )
      },
    )
    return () => {
      active = false
    }
  }, [profileId, groupId, attempt])
  const refresh = () => {
    setError(undefined)
    setPreview(undefined)
    setAttempt((n) => n + 1)
  }
  const submit = async () => {
    if (!selected || !preview || preview.priority === null || busy) return
    setBusy(true)
    try {
      await assignStoredProfileToGroup(
        profileId,
        selected.id,
        name,
        preview.key,
      )
      onAssigned(selected.name)
    } catch (e) {
      const cause = toConsoleAPIError(e)?.cause
      if (cause?.kind === 'http-status' && cause.status === 409) {
        setPreview(undefined)
        setError(
          'The assignment conflicts with the current group or profile. Check its priority and existing assignments, then refresh the preview.',
        )
      } else
        setError(
          'Could not confirm the assignment. Check your access and try again.',
        )
      setBusy(false)
    }
  }
  const count = preview?.counts
  return (
    <CreateDialog
      open
      title="Assign to a group"
      description="This assignment follows group membership and keeps this exact profile revision, even after a replacement."
      submitLabel="Assign profile"
      submitDisabled={busy || preview?.priority == null || !selected}
      onSubmit={submit}
      busy={busy}
      onClose={() => {
        if (!busy) onClose()
      }}
      error={error}
    >
      <p>
        {name} ·{' '}
        {revision === undefined ? 'Saved revision' : `Revision ${revision}`}
      </p>
      <details>
        <summary>Revision identifier</summary>
        <IdentifierCopy value={profileId} label="profile revision identifier" />
      </details>
      {directory === undefined ? (
        <p role="status">Loading groups</p>
      ) : directory === 'failed' ? (
        <p role="alert">
          Groups could not be read.{' '}
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              setDirectory(undefined)
              setDirectoryAttempt((value) => value + 1)
            }}
          >
            Try again
          </Button>
        </p>
      ) : (
        <>
          {!directory.complete ? (
            <p>Only part of the group list is available.</p>
          ) : null}
          {directory.groups.length === 0 ? (
            <p>
              No static groups found.{' '}
              <Link className="ui-inline-link" to="/devices/groups">
                Open Groups
              </Link>{' '}
              to create one.
            </p>
          ) : (
            <Field id="profile-group" label="Static group">
              <NativeSelect
                id="profile-group"
                value={groupId}
                disabled={busy}
                onChange={(e) => {
                  setGroupId(e.target.value)
                  setPreview(undefined)
                  setError(undefined)
                }}
              >
                <option value="">Choose a group</option>
                {directory.groups.map((group) => (
                  <option key={group.id} value={group.id}>
                    {group.name}
                  </option>
                ))}
              </NativeSelect>
            </Field>
          )}
        </>
      )}
      {selected ? (
        <>
          {preview && count ? (
            <div className="flex flex-col gap-2">
              <p>
                Eligible now · Mac: {count.macos} · iPhone: {count.iphone} ·
                iPad: {count.ipad}
              </p>
              {count.ineligible > 0 ? (
                <p>
                  Not eligible: {count.ineligible}. Check enrolment, platform
                  support and profile installation rights.
                </p>
              ) : null}
              {count.unlinked > 0 ? (
                <p>Without a verified MDM link: {count.unlinked}.</p>
              ) : null}
              {count.macos + count.iphone + count.ipad === 0 ? (
                <p>
                  {count.ineligible + count.unlinked === 0
                    ? 'This group has no members.'
                    : 'No members currently qualify.'}{' '}
                  The assignment will cover eligible devices that join later.
                </p>
              ) : null}
              {preview.priority === null ? (
                preview.setInGit ? (
                  <p>
                    Set the configuration priority in Git before assigning a
                    profile.
                  </p>
                ) : (
                  <p>
                    <Link
                      className="ui-inline-link"
                      to={`/devices/groups/${groupId}`}
                    >
                      Set configuration priority for {selected.name}
                    </Link>{' '}
                    before assigning a profile.
                  </p>
                )
              ) : (
                <p>
                  Configuration priority: {preview.priority}. Device settings
                  take precedence. Among groups, the greatest priority number
                  wins.
                </p>
              )}
            </div>
          ) : !error ? (
            <p>Checking eligible devices</p>
          ) : null}
          {preview || error ? (
            <Button variant="secondary" disabled={busy} onClick={refresh}>
              Refresh preview
            </Button>
          ) : null}
        </>
      ) : null}
    </CreateDialog>
  )
}
