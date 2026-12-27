import { useEffect, useId, useState } from 'react'
import { Button } from '@m7kni/ui'
import type { AssignmentScope, RoleAssignment } from '../../auth-client'
import { Dialog } from '../../components'
import { SavedGroupMultiPicker } from '../../components/saved-group-picker'
import {
  createDeviceGroupsAPI,
  type DeviceGroup,
} from '../fleet/device-groups-api'
import type { AccessUser } from './access-api'
import { AccessMessage, accessCopyClassName } from './access-presentation'

export const fleetScope = { kind: 'fleet' } as const

export function deviceGroupScopeLabel(
  scope?: AssignmentScope,
  groups: readonly Pick<DeviceGroup, 'id' | 'name'>[] = [],
): string {
  if (!scope) return 'No assignment'
  if (scope.kind === 'fleet') return 'All devices'
  if (scope.deviceGroupIds.length === 0) return 'No devices'
  return scope.deviceGroupIds
    .map((id) => groups.find((group) => group.id === id)?.name ?? id)
    .join(', ')
}

export function deviceGroupScopeChanged(
  current: AssignmentScope,
  draft: AssignmentScope,
): boolean {
  if (current.kind !== 'groups' || draft.kind !== 'groups')
    return current.kind !== draft.kind
  const ids = new Set(current.deviceGroupIds)
  return (
    ids.size !== draft.deviceGroupIds.length ||
    draft.deviceGroupIds.some((id) => !ids.has(id))
  )
}

const api = createDeviceGroupsAPI()
/** Resolve group names beyond the first page for scopes and credentials. */
export async function loadAllDeviceGroups(): Promise<readonly DeviceGroup[]> {
  const items: DeviceGroup[] = []
  const seenCursors = new Set<string>()
  let cursor: string | undefined
  for (;;) {
    const page = await api.list(cursor === undefined ? {} : { cursor })
    items.push(...page.items)
    if (page.nextCursor === null || seenCursors.has(page.nextCursor)) break
    seenCursors.add(page.nextCursor)
    cursor = page.nextCursor
  }
  return items
}

/** Load the catalogue once per editor, only when a group limit is selected. */
export function ScopeFields({
  scope,
  onChange,
  disabled,
  groups,
  emptySelection = 'No groups selected. This assignment gives access to no devices.',
}: {
  readonly emptySelection?: string
  readonly scope: AssignmentScope
  readonly onChange: (scope: AssignmentScope) => void
  readonly disabled: boolean
  readonly groups?: readonly DeviceGroup[]
}) {
  const name = useId()
  const [catalogue, setCatalogue] = useState<readonly DeviceGroup[] | null>()
  const available = groups ?? catalogue
  useEffect(() => {
    if (scope.kind !== 'groups' || available !== undefined) return
    let current = true
    void loadAllDeviceGroups().then(
      (items) => {
        if (current) setCatalogue(items)
      },
      () => {
        if (current) setCatalogue(null)
      },
    )
    return () => {
      current = false
    }
  }, [scope.kind, available])
  const selected = scope.kind === 'groups' ? scope.deviceGroupIds : []
  const reported =
    available?.filter(
      (group) => selected.includes(group.id) && group.deviceReportedMembership,
    ) ?? []
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="text-sm font-medium text-ink">Access scope</legend>
      <label className="flex items-start gap-2 text-sm text-ink">
        <input
          type="radio"
          name={name}
          value="fleet"
          checked={scope.kind === 'fleet'}
          disabled={disabled}
          onChange={() => onChange(fleetScope)}
        />
        All devices (fleet-wide)
      </label>
      <label className="flex items-start gap-2 text-sm text-ink">
        <input
          type="radio"
          name={name}
          value="groups"
          checked={scope.kind === 'groups'}
          disabled={disabled}
          onChange={() => onChange({ kind: 'groups', deviceGroupIds: [] })}
        />
        Selected device groups
      </label>
      {scope.kind === 'groups' ? (
        <>
          {available === undefined ? (
            <p className={accessCopyClassName}>Loading device groups…</p>
          ) : available === null ? (
            <>
              <AccessMessage failed>
                Device groups could not be loaded.
              </AccessMessage>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={disabled}
                onClick={() => setCatalogue(undefined)}
              >
                Try again
              </Button>
            </>
          ) : (
            <SavedGroupMultiPicker
              label="Assigned device groups"
              groups={available}
              selected={selected}
              onChange={(deviceGroupIds) =>
                onChange({ kind: 'groups', deviceGroupIds })
              }
              disabled={disabled}
            />
          )}
          {selected.length === 0 ? (
            <p className={accessCopyClassName}>{emptySelection}</p>
          ) : null}
          {reported.length > 0 ? (
            <p className={accessCopyClassName} role="note">
              Warning: {reported.map((group) => group.name).join(', ')}{' '}
              {reported.length === 1 ? 'uses' : 'use'} device-reported facts for
              membership. A device can change its own reported facts.
            </p>
          ) : null}
        </>
      ) : null}
    </fieldset>
  )
}

type DialogProps = {
  readonly user: AccessUser
  readonly assignment: RoleAssignment
  readonly roleLabel: string
  readonly groups?: readonly DeviceGroup[]
  readonly submitting?: boolean
  readonly error?: string | null
  readonly onClose: () => void
  readonly onSave: (
    user: AccessUser,
    scope: AssignmentScope,
  ) => Promise<void> | void
}

export function DeviceGroupScopeDialog({
  user,
  assignment,
  roleLabel,
  groups,
  submitting = false,
  error = null,
  onClose,
  onSave,
}: DialogProps) {
  const current = assignment.scope
  const [scope, setScope] = useState(current)
  const personName =
    user.displayName ?? user.ssoProfile?.name ?? user.email ?? 'this person'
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
          <Button
            disabled={submitting || !deviceGroupScopeChanged(current, scope)}
            onClick={() => void onSave(user, scope)}
          >
            {submitting ? 'Saving…' : 'Save scope'}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <p className={accessCopyClassName}>
          {assignment.source === 'scim' &&
            'Saving replaces the previous directory connection’s assignments with local roles. '}
          {roleLabel}: {deviceGroupScopeLabel(current, user.deviceGroupScope)}{' '}
          to {deviceGroupScopeLabel(scope, user.deviceGroupScope)}. Other roles
          keep their scopes. A narrower scope can revoke API tokens that need
          wider access.
        </p>
        <ScopeFields
          scope={scope}
          groups={groups}
          onChange={setScope}
          disabled={submitting}
        />
        {error !== null ? <AccessMessage failed>{error}</AccessMessage> : null}
      </div>
    </Dialog>
  )
}
