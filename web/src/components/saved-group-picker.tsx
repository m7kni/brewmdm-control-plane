import type { DeviceGroup } from '../features/fleet/device-groups-api'
import {
  EntityPicker,
  validateUUIDIdentifier,
  type EntityPickerOption,
} from './entity-picker'

/** Counts describe the exact revision offered by the owning form, never a newer revision. */
export function SavedGroupPicker({
  groups,
  selected,
  onChange,
  label,
  disabled = false,
}: {
  readonly groups: readonly DeviceGroup[]
  readonly selected: string
  readonly onChange: (identifier: string) => void
  readonly label: string
  readonly disabled?: boolean
}) {
  return (
    <EntityPicker
      label={label}
      entityKind="group"
      options={groupOptions(groups, (group) => group.endpointCount)}
      selectedIdentifiers={selected === '' ? [] : [selected]}
      onChange={(ids) => onChange(ids[0] ?? '')}
      validateIdentifier={validateUUIDIdentifier}
      selectionLimit={1}
      disabled={disabled}
      allowPaste={false}
    />
  )
}

/**
 * The same picker for a form that takes several groups. A selected identifier
 * the offered groups do not include stays selected, and the picker names it as
 * unknown so the owner can still remove it.
 */
export function SavedGroupMultiPicker({
  groups,
  selected,
  onChange,
  label,
  disabled = false,
}: {
  readonly groups: readonly DeviceGroup[]
  readonly selected: readonly string[]
  readonly onChange: (identifiers: readonly string[]) => void
  readonly label: string
  readonly disabled?: boolean
}) {
  return (
    <EntityPicker
      label={label}
      entityKind="group"
      options={groupOptions(groups, (group) => group.memberCount)}
      selectedIdentifiers={selected}
      onChange={onChange}
      validateIdentifier={validateUUIDIdentifier}
      disabled={disabled}
      allowPaste={false}
    />
  )
}

function groupOptions(
  groups: readonly DeviceGroup[],
  count: (group: DeviceGroup) => number,
): readonly EntityPickerOption[] {
  return groups.map((group) => ({
    kind: 'group',
    identifier: group.id,
    name: group.name,
    memberCount: count(group),
    context: `Revision ${group.currentRevision}`,
  }))
}
