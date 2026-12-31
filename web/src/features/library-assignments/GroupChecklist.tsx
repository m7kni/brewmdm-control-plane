import { useState, type ReactNode } from 'react'
import { Button } from '../../components'
import { useUnsavedChanges } from '../../components/unsaved-changes'
import {
  assignmentSaveFailure,
  checklistOptions,
  sameGroups,
  type GroupOption,
} from './group-directory'
import type { GroupDirectoryState } from './use-group-directory'

// One library item's assignment, edited on the item: tick the groups it
// reaches and save. Unlike a cohort workload an empty selection is allowed and
// means the item reaches no group, so it can be withdrawn here.

export function GroupChecklist({
  directory,
  assigned,
  locked,
  canEdit,
  cannotEditReason,
  withdrawal,
  refresh,
  renderSelection,
  onDeselect,
  onSave,
}: {
  readonly directory: GroupDirectoryState
  readonly assigned: readonly string[]
  /** Assigned groups that are managed elsewhere, so they stay ticked here. */
  readonly locked?: readonly string[]
  readonly canEdit: boolean
  readonly cannotEditReason: string
  /** What an empty selection does to this kind of item. */
  readonly withdrawal: string
  /** When set, an unchanged non-empty assignment can be saved again to refresh it. */
  readonly refresh?: string
  readonly renderSelection?: (
    groups: readonly GroupOption[],
    disabled: boolean,
  ) => ReactNode
  readonly onDeselect?: (groupId: string) => void
  /** Resolves to false when the person backs out of a confirmation. */
  readonly onSave: (groupIds: readonly string[]) => Promise<void | false>
}) {
  const [selected, setSelected] = useState<ReadonlySet<string>>(
    () => new Set(assigned),
  )
  const [working, setWorking] = useState(false)
  const [message, setMessage] = useState<{
    readonly tone: 'ok' | 'fail'
    readonly text: string
  } | null>(null)
  useUnsavedChanges(!sameGroups([...selected], assigned))
  if (directory.kind === 'loading')
    return <p className="m-0 text-ink-muted">Loading groups</p>
  if (directory.kind === 'failed')
    return (
      <p className="m-0 text-ink-muted" role="alert">
        Groups could not be loaded, so the assignment cannot be edited here.
      </p>
    )
  const options = checklistOptions(directory.directory, assigned)
  const changed = !sameGroups([...selected], assigned)
  const added = options.filter(
    (group) => selected.has(group.id) && !assigned.includes(group.id),
  )
  const removed = options.filter(
    (group) => assigned.includes(group.id) && !selected.has(group.id),
  )
  const toggle = (id: string, on: boolean) => {
    const next = new Set(selected)
    if (on) next.add(id)
    else {
      next.delete(id)
      onDeselect?.(id)
    }
    setSelected(next)
    setMessage(null)
  }
  const save = async () => {
    setWorking(true)
    setMessage(null)
    try {
      if ((await onSave([...selected])) === false) return
      setMessage({
        tone: 'ok',
        text:
          selected.size === 0
            ? 'Assignment withdrawn: no groups.'
            : `Assignment saved: ${selected.size} ${selected.size === 1 ? 'group' : 'groups'}.`,
      })
    } catch (error) {
      setMessage({ tone: 'fail', text: assignmentSaveFailure(error) })
    } finally {
      setWorking(false)
    }
  }
  return (
    <fieldset
      className="m-0 flex flex-col gap-2 border border-border p-4"
      aria-label="Assigned groups"
    >
      <legend className="px-1 text-sm font-semibold">Assigned groups</legend>
      {options.length === 0 ? (
        <p className="m-0 text-sm text-ink-muted">
          No groups exist yet. Create one under Devices, then assign it here.
        </p>
      ) : (
        options.map((group) => (
          <label key={group.id} className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={selected.has(group.id)}
              disabled={
                !canEdit || working || locked?.includes(group.id) === true
              }
              onChange={(event) => toggle(group.id, event.target.checked)}
            />
            {group.name}
            {locked?.includes(group.id) === true ? ' (managed in Git)' : null}
          </label>
        ))
      )}
      {directory.directory.complete ? null : (
        <p className="m-0 text-sm text-ink-muted" role="status">
          The group list is incomplete: groups beyond it are not offered here.
        </p>
      )}
      {renderSelection?.(
        options.filter(({ id }) => selected.has(id)),
        !canEdit || working,
      )}
      <div className="text-sm" role="status">
        {selected.size === 0
          ? 'No groups selected.'
          : selected.size === 1
            ? '1 group selected.'
            : `${selected.size} groups selected.`}
        {added.length > 0 ? (
          <div>Add to {added.map((group) => group.name).join(', ')}</div>
        ) : null}
        {removed.length > 0 ? (
          <div>Remove from {removed.map((group) => group.name).join(', ')}</div>
        ) : null}
      </div>
      <p className="m-0 text-sm text-ink-muted">{withdrawal}</p>
      <div className="flex flex-wrap items-center gap-3">
        <Button
          disabled={!canEdit || working || !changed}
          disabledReason={
            !canEdit
              ? cannotEditReason
              : !changed
                ? 'Tick or untick a group to change the assignment.'
                : undefined
          }
          onClick={() => void save()}
        >
          Save assignment
        </Button>
        {refresh !== undefined && assigned.length > 0 && !changed ? (
          <Button
            variant="secondary"
            disabled={!canEdit || working}
            disabledReason={canEdit ? undefined : cannotEditReason}
            onClick={() => void save()}
          >
            {refresh}
          </Button>
        ) : null}
        {message === null ? null : (
          <span role={message.tone === 'fail' ? 'alert' : 'status'}>
            {message.text}
          </span>
        )}
      </div>
    </fieldset>
  )
}
