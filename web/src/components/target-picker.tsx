import { useEffect, useEffectEvent, useMemo, useState } from 'react'
import { createOwnerApiClient } from '../admin-api'
import {
  createDeviceGroupsAPI,
  type DeviceGroup,
  type DeviceGroupsAPI,
} from '../features/fleet/device-groups-api'
import { DevicePicker, agentDeviceSource } from './device-picker'
import {
  EntityPicker,
  validateUUIDIdentifier,
  type EntityPickerOption,
} from './entity-picker'

/** List the choices with their exact saved revision, without detail reads. */
export async function loadTargetGroups(
  client: Pick<DeviceGroupsAPI, 'list'>,
  halted: () => boolean,
): Promise<readonly DeviceGroup[]> {
  const groups: DeviceGroup[] = []
  const seen = new Set<string>()
  let cursor: string | null = null
  do {
    if (halted()) break
    const page = await client.list(cursor === null ? undefined : { cursor })
    groups.push(...page.items)
    cursor = page.nextCursor
    if (cursor !== null) {
      if (seen.has(cursor))
        throw new Error('The group list repeated a page cursor.')
      seen.add(cursor)
    }
  } while (cursor !== null)
  return groups
}

interface TargetPickerProps {
  readonly label: string
  readonly kind: 'device' | 'group'
  readonly selected: readonly string[]
  readonly onChange: (identifiers: readonly string[]) => void
  readonly disabled?: boolean
  readonly single?: boolean
  readonly activeOnly?: boolean
  /** Device pickers only. Leaves out Linux devices, for actions the server refuses on them. */
  readonly excludeLinux?: boolean
  /**
   * False while the picker sits in a closed, still-mounted container such as
   * the create drawer. Nothing is read until it turns true, and each reopen
   * refreshes the options.
   */
  readonly active?: boolean
  readonly onRevision?: (revision: number | null) => void
  /** Offers the identifier paste box. Defaults to on, as every earlier caller expects. */
  readonly allowPaste?: boolean
  /**
   * Group pickers only. Reports the revision each listed group shows right now:
   * the freshly loaded map when a load completes, and null while the picker is
   * closed or reloading or when the load failed. A caller that must send the
   * revision it displays derives it from this map at submit time instead of
   * remembering the value from the moment of selection.
   */
  readonly onRevisions?: (revisions: ReadonlyMap<string, number> | null) => void
  /** Group pickers only. Member counts, reported alongside the revisions. */
  readonly onMemberCounts?: (counts: ReadonlyMap<string, number> | null) => void
  /**
   * Device pickers only. Offers to select every device the picker can offer,
   * whatever the search shows, which reads every page.
   */
  readonly selectAll?: boolean
  /**
   * True while "Select all devices" is still reading pages: the selection is
   * not yet what was asked for, so a caller holds its submission.
   */
  readonly onSelectingAll?: (selecting: boolean) => void
}

export function TargetPicker(props: TargetPickerProps) {
  if (props.active === false) return null
  return props.kind === 'device' ? (
    <DeviceTargetPicker {...props} />
  ) : (
    <GroupTargetPicker {...props} />
  )
}

function DeviceTargetPicker({
  label,
  selected,
  onChange,
  disabled,
  single,
  allowPaste,
  activeOnly = true,
  excludeLinux = false,
  onRevision,
  selectAll,
  onSelectingAll,
}: TargetPickerProps) {
  const source = useMemo(
    () =>
      agentDeviceSource(createOwnerApiClient(), {
        ...(activeOnly ? { status: 'active' } : {}),
        ...(excludeLinux ? { platform: 'macos' } : {}),
      }),
    [activeOnly, excludeLinux],
  )
  return (
    <DevicePicker
      label={label}
      source={source}
      selectedIdentifiers={selected}
      onChange={(ids) => {
        onChange(ids)
        onRevision?.(null)
      }}
      validateIdentifier={validateUUIDIdentifier}
      disabled={disabled}
      selectionLimit={single ? 1 : undefined}
      allowPaste={allowPaste}
      selectAll={selectAll}
      onSelectingAll={onSelectingAll}
    />
  )
}

function GroupTargetPicker({
  onRevisions,
  onMemberCounts,
  ...props
}: TargetPickerProps) {
  const [groups, setGroups] = useState<readonly DeviceGroup[] | null>(null)
  const [failed, setFailed] = useState(false)
  const publishRevisions = useEffectEvent(
    (value: ReadonlyMap<string, number> | null) => onRevisions?.(value),
  )
  const publishMemberCounts = useEffectEvent(
    (value: ReadonlyMap<string, number> | null) => onMemberCounts?.(value),
  )

  useEffect(() => {
    publishRevisions(null)
    let cancelled = false
    async function load() {
      const groups = await loadTargetGroups(
        createDeviceGroupsAPI(),
        () => cancelled,
      )
      if (cancelled) return
      setGroups(groups)
      publishMemberCounts(
        new Map(groups.map((group) => [group.id, group.endpointCount])),
      )
      publishRevisions(
        new Map(groups.map((group) => [group.id, group.currentRevision])),
      )
    }
    void load().catch(() => {
      if (!cancelled) setFailed(true)
    })
    return () => {
      cancelled = true
      publishRevisions(null)
      publishMemberCounts(null)
    }
  }, [])

  const options = useMemo(
    () =>
      (groups ?? []).map((group) => ({
        kind: 'group' as const,
        identifier: group.id,
        name: group.name,
        memberCount: group.endpointCount,
        context: `Saved revision ${group.currentRevision}`,
      })),
    [groups],
  )
  return (
    <div>
      {groups === null && !failed ? (
        <p role="status">Loading group names and membership…</p>
      ) : null}
      {failed ? (
        <p role="status">
          Group names and membership unavailable. Existing selections are
          unchanged.
        </p>
      ) : null}
      <TargetChoices
        {...props}
        options={options}
        onChange={(ids) => {
          props.onChange(ids)
          props.onRevision?.(
            groups?.find((group) => group.id === ids[0])?.currentRevision ??
              null,
          )
        }}
      />
    </div>
  )
}

function TargetChoices({
  label,
  kind,
  selected,
  onChange,
  disabled,
  single,
  allowPaste,
  options,
}: TargetPickerProps & { options: readonly EntityPickerOption[] }) {
  return (
    <EntityPicker
      label={label}
      entityKind={kind}
      options={options}
      selectedIdentifiers={selected}
      onChange={onChange}
      validateIdentifier={validateUUIDIdentifier}
      disabled={disabled}
      selectionLimit={single ? 1 : undefined}
      allowPaste={allowPaste}
    />
  )
}
