import { useState } from 'react'
import { Button } from '@m7kni/ui'
import { Dialog } from '../../components'
import { SavedGroupMultiPicker } from '../../components/saved-group-picker'
import type { DeviceGroup } from '../fleet/device-groups-api'
import type { AccessUser } from './access-api'
import { AccessMessage, accessCopyClassName } from './access-presentation'

export type DeviceGroupScopeMode = 'fleet' | 'groups'

/** Concise summary of a person's device-group scope for the People table. */
export function deviceGroupScopeLabel(
  user: Pick<AccessUser, 'deviceGroupScope'>,
): string {
  const scope = user.deviceGroupScope
  if (scope === undefined) return 'All devices'
  if (scope.length === 0) return 'Scoped (no groups)'
  if (scope.length === 1) return scope[0]!.name
  if (scope.length === 2) return `${scope[0]!.name}, ${scope[1]!.name}`
  return `${scope[0]!.name}, ${scope[1]!.name} +${scope.length - 2}`
}

/** Validation note for the group-scope editor before saving. */
export function deviceGroupScopeSelectionError(
  mode: DeviceGroupScopeMode,
  selectedIds: readonly string[],
): string | null {
  if (mode === 'groups' && selectedIds.length === 0)
    return 'Select at least one device group, or choose All devices to clear the scope.'
  return null
}

/** Whether the editor's draft differs from the person's current saved scope. */
export function deviceGroupScopeChanged(
  user: Pick<AccessUser, 'deviceGroupScope'>,
  mode: DeviceGroupScopeMode,
  selectedIds: readonly string[],
): boolean {
  if (mode === 'fleet') return user.deviceGroupScope !== undefined
  if (user.deviceGroupScope === undefined) return selectedIds.length > 0
  const current = user.deviceGroupScope.map(({ id }) => id).sort()
  const draft = [...new Set(selectedIds)].sort()
  return (
    current.length !== draft.length ||
    current.some((id, index) => id !== draft[index])
  )
}

export type DeviceGroupScopeDialogProps = {
  readonly user: AccessUser | null
  readonly groups: readonly DeviceGroup[]
  readonly groupsLoading?: boolean
  readonly groupsError?: string | null
  readonly onRetryGroups?: () => void
  readonly submitting?: boolean
  readonly error?: string | null
  readonly onClose: () => void
  readonly onSave: (
    user: AccessUser,
    deviceGroupIds: readonly string[] | null,
  ) => Promise<void> | void
}

/** Modal editor to set, edit, or clear a person's device-group scope. */
export function DeviceGroupScopeDialog(props: DeviceGroupScopeDialogProps) {
  if (props.user === null) return null
  return (
    <DeviceGroupScopeEditor key={props.user.id} {...props} user={props.user} />
  )
}

function DeviceGroupScopeEditor({
  user,
  groups,
  groupsLoading = false,
  groupsError = null,
  onRetryGroups,
  submitting = false,
  error = null,
  onClose,
  onSave,
}: Omit<DeviceGroupScopeDialogProps, 'user'> & { readonly user: AccessUser }) {
  const [mode, setMode] = useState<DeviceGroupScopeMode>(() =>
    user.deviceGroupScope === undefined ? 'fleet' : 'groups',
  )
  const [selectedIds, setSelectedIds] = useState<readonly string[]>(
    () => user.deviceGroupScope?.map(({ id }) => id) ?? [],
  )
  const personName =
    user.displayName ?? user.ssoProfile?.name ?? user.email ?? 'this person'
  const selectionError = deviceGroupScopeSelectionError(mode, selectedIds)
  const changed = deviceGroupScopeChanged(user, mode, selectedIds)
  const deviceReportedGroups =
    mode === 'groups'
      ? groups.filter(
          (group) =>
            selectedIds.includes(group.id) &&
            group.deviceReportedMembership === true,
        )
      : []
  const canSave =
    !submitting &&
    changed &&
    selectionError === null &&
    !(mode === 'groups' && groupsLoading)

  const submit = () => {
    if (!canSave) return
    void onSave(user, mode === 'fleet' ? null : [...new Set(selectedIds)])
  }

  return (
    <Dialog
      open
      portal
      title={`Device-group scope for ${personName}`}
      onClose={() => {
        if (!submitting) onClose()
      }}
      actions={
        <>
          <Button variant="outline" disabled={submitting} onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={!canSave} onClick={submit}>
            {submitting ? 'Saving…' : 'Save scope'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <p className={accessCopyClassName}>
          Choose whether this person manages the whole fleet or only devices in
          selected device groups. Saving a group scope hides fleet-wide
          navigation and revokes any existing API tokens for this person.
        </p>
        <fieldset className="flex flex-col gap-2">
          <legend className="text-sm font-medium text-ink">Access scope</legend>
          <label className="flex items-start gap-2 text-sm text-ink">
            <input
              type="radio"
              name={`device-scope-mode-${user.id}`}
              value="fleet"
              checked={mode === 'fleet'}
              disabled={submitting}
              onChange={() => setMode('fleet')}
            />
            <span>
              <strong>All devices (fleet-wide)</strong> - full access granted by
              their role.
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm text-ink">
            <input
              type="radio"
              name={`device-scope-mode-${user.id}`}
              value="groups"
              checked={mode === 'groups'}
              disabled={submitting}
              onChange={() => setMode('groups')}
            />
            <span>
              <strong>Selected device groups</strong> - only devices currently
              in the assigned groups.
            </span>
          </label>
        </fieldset>
        {user.deviceGroupScope !== undefined &&
        user.deviceGroupScope.length === 0 ? (
          <p className={accessCopyClassName}>
            Every device group previously assigned to this scope has been
            deleted. This person currently sees no devices until you assign at
            least one group or choose All devices.
          </p>
        ) : null}
        {mode === 'groups' ? (
          groupsLoading ? (
            <p className={accessCopyClassName}>Loading device groups…</p>
          ) : groupsError !== null ? (
            <div className="flex flex-col gap-2">
              <AccessMessage failed>{groupsError}</AccessMessage>
              {onRetryGroups ? (
                <div>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={submitting}
                    onClick={onRetryGroups}
                  >
                    Try again
                  </Button>
                </div>
              ) : null}
            </div>
          ) : (
            <SavedGroupMultiPicker
              label="Assigned device groups"
              groups={groups}
              selected={selectedIds}
              onChange={setSelectedIds}
              disabled={submitting}
            />
          )
        ) : null}
        {deviceReportedGroups.length > 0 ? (
          <p className={accessCopyClassName} role="note">
            Warning:{' '}
            {deviceReportedGroups.map((group) => group.name).join(', ')}{' '}
            {deviceReportedGroups.length === 1 ? 'uses' : 'use'} device-reported
            facts for membership. A device can change its own reported facts.
          </p>
        ) : null}
        {selectionError !== null ? (
          <p className={accessCopyClassName}>{selectionError}</p>
        ) : null}
        {error !== null ? <AccessMessage failed>{error}</AccessMessage> : null}
      </div>
    </Dialog>
  )
}
