import { NativeSelect } from '@m7kni/ui'
import { useState } from 'react'
import { CreateDialog, Field, QueryBoundary } from '../../components'
import { SavedGroupPicker } from '../../components/saved-group-picker'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createDeviceGroupsAPI,
  type DeviceGroup,
} from '../fleet/device-groups-api'
import {
  createVersionLockApi,
  type VersionLockGroupLock,
  type VersionLockManifest,
} from './version-lock-api'

// Enough pages for any fleet this console serves; a longer list stops here
// rather than looping on a server that keeps returning a cursor.
const groupPageLimit = 50

async function listAllGroups(): Promise<readonly DeviceGroup[]> {
  const api = createDeviceGroupsAPI()
  const groups: DeviceGroup[] = []
  let cursor: string | undefined
  for (let page = 0; page < groupPageLimit; page += 1) {
    const result = await api.list(cursor === undefined ? {} : { cursor })
    groups.push(...result.items)
    if (result.nextCursor === null) break
    cursor = result.nextCursor
  }
  return groups
}

const withdraw = 'withdraw'

// Lock a device group to a manifest, change its manifest, or withdraw its
// lock. The lock follows the group's current membership and is advisory: it
// changes no device policy until devices can receive version locks.
export function VersionLockGroupLockDialog({
  manifests,
  groupLocks,
  initialGroupId = '',
  onSaved,
  onClose,
}: {
  readonly manifests: readonly VersionLockManifest[]
  readonly groupLocks: readonly VersionLockGroupLock[]
  readonly initialGroupId?: string
  readonly onSaved: (changed: boolean) => void
  readonly onClose: () => void
}) {
  const { state, reload } = useConsoleQuery<readonly DeviceGroup[]>({
    key: 'version-lock-device-groups',
    load: listAllGroups,
    missing: 'Device groups',
    count: (groups) => groups.length,
  })
  const current = (groupId: string) =>
    groupLocks.find((lock) => lock.groupId === groupId)
  const [groupId, setGroupId] = useState(initialGroupId)
  const [choice, setChoice] = useState(
    () => current(initialGroupId)?.manifestDigest ?? '',
  )
  const [posting, setPosting] = useState(false)
  const [errorMessage, setErrorMessage] = useState('')
  const lock = current(groupId)
  const save = async () => {
    setPosting(true)
    setErrorMessage('')
    try {
      const result = await createVersionLockApi().setGroupLock(
        groupId,
        choice === withdraw ? null : choice,
        lock?.revision ?? 0,
      )
      onSaved(result.changed)
    } catch (error) {
      const cause = toConsoleAPIError(error)?.cause
      if (cause?.kind === 'http-status' && cause.status === 409) {
        setErrorMessage(
          'The group lock changed after this page loaded, or the manifest no longer matches its Brewfile. Close this dialog, refresh and try again. Generate a new manifest if its Brewfile has changed.',
        )
      } else if (cause?.kind === 'http-status' && cause.status === 403) {
        setErrorMessage('Locking a group needs policy activation permission.')
      } else {
        setErrorMessage('Could not save the group lock. Try again.')
      }
    } finally {
      setPosting(false)
    }
  }
  return (
    <CreateDialog
      open
      title="Lock a group to a manifest"
      description="Devices in the group are compared against this manifest. The lock follows the group's current members and does not change device policy or install software. A device in two groups locked to different manifests is shown as a conflict and compared against neither."
      submitLabel={posting ? 'Saving…' : 'Save group lock'}
      busy={posting}
      submitDisabled={
        groupId === '' ||
        choice === '' ||
        (choice === withdraw && lock?.manifestDigest == null)
      }
      error={errorMessage || undefined}
      onClose={onClose}
      onSubmit={() => {
        if (!posting) void save()
      }}
    >
      <QueryBoundary
        state={state}
        subject="device groups"
        capability="device-groups.read"
        onRetry={reload}
        empty={{
          when: (groups) => groups.length === 0,
          view: <p>Create a device group before locking one.</p>,
        }}
      >
        {(groups) => (
          <>
            <SavedGroupPicker
              label="Device group"
              groups={groups}
              selected={groupId}
              disabled={posting}
              onChange={(next) => {
                setGroupId(next)
                setChoice(current(next)?.manifestDigest ?? '')
              }}
            />
            <Field id="version-lock-group-manifest" label="Manifest">
              <NativeSelect
                value={choice}
                disabled={posting || groupId === ''}
                onChange={(event) => setChoice(event.currentTarget.value)}
              >
                <option value="">Select a manifest</option>
                {manifests.map((manifest) => (
                  <option
                    key={manifest.manifestId}
                    value={manifest.manifestDigest}
                  >
                    {manifest.snapshotId} ·{' '}
                    {manifest.manifestDigest.slice(0, 12)}
                    {manifest.manifestDigest === lock?.manifestDigest
                      ? ' (current)'
                      : ''}
                  </option>
                ))}
                {lock?.manifestDigest != null && (
                  <option value={withdraw}>No lock (withdraw)</option>
                )}
              </NativeSelect>
            </Field>
          </>
        )}
      </QueryBoundary>
    </CreateDialog>
  )
}
