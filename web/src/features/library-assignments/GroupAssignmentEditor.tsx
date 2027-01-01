import { Timestamp } from '../../components/timestamp'
import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, ConfirmWithBlastRadius } from '../../components'
import * as cohort from '../mdm-cohorts/cohort-api'
import { ExceptionList } from '../mdm-cohorts/ExceptionList'
import { groupNamesLabel, overlapPayloadKind } from '../mdm-cohorts/cohort-view'
import { PublishedGroupOverlap } from '../mdm-configuration/SettingOverlapNotice'
import { assignmentRefusal } from './assignment-guard'

// Assignment is edited on the library item: tick the groups the item reaches
// and save. Saving previews the cohort workload and publishes only a preview
// the server calls publishable; a conflict is named, never overridden here.

const emptyGroupsRefusal =
  'Choose an include group before saving. To stop delivery, withdraw the item from its targets instead.'

function selectionChanged(
  selected: ReadonlySet<string>,
  previous: readonly string[],
) {
  return (
    selected.size !== previous.length ||
    previous.some((id) => !selected.has(id))
  )
}

export function GroupAssignmentEditor({
  sourceId,
  kind,
  choices,
  standingGroupIds,
  standingGroupsWithheld,
  fleetControl,
  keepMacCohortControl = false,
  onPublished,
}: {
  readonly sourceId: string
  readonly kind: cohort.Kind
  readonly choices: cohort.Choices
  readonly standingGroupIds: readonly string[]
  readonly standingGroupsWithheld: boolean
  // When present, the item uses the platform-aware standing fleet control.
  readonly fleetControl?: ReactNode
  // An action for other platforms need not replace the existing Mac editor.
  readonly keepMacCohortControl?: boolean
  readonly onPublished: () => void
}) {
  const { hasCapability } = useCapabilities()
  const matching = choices.workloads.filter(
    (workload) => workload.kind === kind && workload.sourceId === sourceId,
  )
  const existing = matching[0]
  // The Group assignments page can add one source several times. This editor
  // updates a single workload, so it refuses to edit when more than one
  // assigns the item rather than leave the others active.
  const refusal = assignmentRefusal(choices, kind, sourceId)
  const several = refusal !== null
  const [included, setIncluded] = useState<ReadonlySet<string>>(
    () => new Set(matching.flatMap((workload) => workload.includeGroups)),
  )
  const [excluded, setExcluded] = useState<ReadonlySet<string>>(
    () => new Set(matching.flatMap((workload) => workload.excludeGroups)),
  )
  const [workloadId] = useState(() => existing?.id ?? crypto.randomUUID())
  const [working, setWorking] = useState(false)
  const [confirmation, setConfirmation] = useState<cohort.Preview | null>(null)
  // Warned about after a save, when the item sets settings at all.
  const payloadKind = overlapPayloadKind(kind)
  const [reached, setReached] = useState<readonly string[] | null>(null)
  const [message, setMessage] = useState<{
    readonly tone: 'ok' | 'fail'
    readonly text: string
  } | null>(null)
  // Server authority: cohort preview needs operations.read and publish needs
  // operations.create (internal/mdm/cohort/service.go), the same gate as the
  // Group assignments page. Owner, Admin and Operator all hold it.
  const canEdit = hasCapability('operations.create')
  const changed =
    selectionChanged(included, existing?.includeGroups ?? []) ||
    selectionChanged(excluded, existing?.excludeGroups ?? [])
  const selectedAll = included.has(cohort.allMacOSDevices)
  const builtIn = choices.groups.find(
    (group) => group.id === cohort.allMacOSDevices,
  )
  const groups = choices.groups.filter(
    (group) => group.id !== cohort.allMacOSDevices,
  )
  const showMacCohortControl =
    keepMacCohortControl || fleetControl === undefined
  const legacyFleetInUse =
    !showMacCohortControl &&
    (existing?.includeGroups.includes(cohort.allMacOSDevices) ?? false)
  const locked =
    !canEdit ||
    working ||
    several ||
    confirmation !== null ||
    legacyFleetInUse ||
    standingGroupsWithheld
  // This editor always requires an explicit group target. It does not edit
  // role-only workloads; the Group assignments page handles those.
  const noGroups = included.size === 0

  const toggle = (id: string, on: boolean) => {
    const next = new Set(on && id === cohort.allMacOSDevices ? [] : included)
    if (on) next.add(id)
    else next.delete(id)
    setIncluded(next)
    setMessage(null)
  }

  const toggleExclusion = (id: string, on: boolean) => {
    const next = new Set(excluded)
    if (on) {
      next.add(id)
      if (included.has(id)) toggle(id, false)
    } else next.delete(id)
    setExcluded(next)
    setMessage(null)
  }

  const publish = async (preview: cohort.Preview) => {
    await cohort.publish(preview.id, '')
    setReached([...included])
    setMessage({
      tone: 'ok',
      text: selectedAll
        ? 'Assignment saved: All devices (macOS).'
        : `Assignment saved: ${included.size} ${included.size === 1 ? 'group' : 'groups'}.`,
    })
    onPublished()
  }

  const confirm = async () => {
    if (
      confirmation === null ||
      !canEdit ||
      working ||
      several ||
      standingGroupsWithheld ||
      legacyFleetInUse
    )
      return
    setWorking(true)
    try {
      await publish(confirmation)
    } catch {
      setMessage({
        tone: 'fail',
        text: 'Publication could not be confirmed. Check the assignment and review a fresh preview before trying again.',
      })
    } finally {
      setWorking(false)
      setConfirmation(null)
    }
  }

  const save = async () => {
    if (locked || noGroups || !changed) return
    setWorking(true)
    setMessage(null)
    setReached(null)
    try {
      const preview = await cohort.preview([
        {
          id: workloadId,
          kind,
          revision: '',
          sourceId,
          roles: existing?.roles ?? [],
          includeGroups: [...included],
          excludeGroups: [...excluded],
          exceptions: existing?.exceptions ?? {},
        },
      ])
      if (!preview.publishable) {
        setMessage({
          tone: 'fail',
          text: `Not saved: ${preview.counts.unknown} unknown and ${preview.counts.conflicting} conflicting devices. Nothing was changed.`,
        })
        return
      }
      setConfirmation(preview)
    } catch {
      setMessage({
        tone: 'fail',
        text: 'The preview could not be loaded. Nothing was changed.',
      })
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
      {showMacCohortControl && builtIn !== undefined ? (
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={selectedAll}
            disabled={locked}
            onChange={(event) => toggle(builtIn.id, event.target.checked)}
          />
          {builtIn.name}
        </label>
      ) : null}
      {fleetControl}
      {standingGroupsWithheld ? (
        <p role="status">
          Standing group assignments are withheld. Group selection is
          unavailable.
        </p>
      ) : groups.length === 0 && builtIn === undefined ? (
        <p className="m-0 text-sm text-ink-muted">
          No groups exist yet. Create one under Devices, then assign it here.
        </p>
      ) : (
        groups.map((group) => {
          const standing = standingGroupIds.includes(group.id)
          return (
            <label key={group.id} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={standing || included.has(group.id)}
                disabled={
                  locked || standing || selectedAll || excluded.has(group.id)
                }
                onChange={(event) => toggle(group.id, event.target.checked)}
              />
              {group.name}
              {standing ? (
                <span className="text-ink-muted">
                  {' '}
                  (standing assignment
                  {excluded.has(group.id) ? '; excluded from the cohort' : ''})
                </span>
              ) : excluded.has(group.id) ? (
                <span className="text-ink-muted"> (excluded)</span>
              ) : null}
            </label>
          )
        })
      )}
      {standingGroupIds.length > 0 ? (
        <p className="m-0 text-sm text-ink-muted">
          Standing groups follow membership separately from the cohort selection
          below.
        </p>
      ) : null}
      {legacyFleetInUse ? (
        <p className="m-0 text-sm">
          Manage the existing macOS cohort on{' '}
          <Link to="/devices/groups/assignments">Group assignments</Link>.
        </p>
      ) : null}
      {groups.length === 0 || standingGroupsWithheld ? null : (
        <details>
          <summary>Excluded groups</summary>
          {groups.map((group) => (
            <label key={group.id} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={excluded.has(group.id)}
                disabled={locked || standingGroupIds.includes(group.id)}
                onChange={(event) =>
                  toggleExclusion(group.id, event.target.checked)
                }
              />
              Exclude {group.name}
            </label>
          ))}
        </details>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <Button
          disabled={locked || !changed || noGroups}
          disabledReason={
            !canEdit
              ? 'Your role cannot change assignments.'
              : several
                ? 'Edit this item on Group assignments.'
                : noGroups && changed
                  ? emptyGroupsRefusal
                  : !changed
                    ? 'Tick or untick a group to change the assignment.'
                    : undefined
          }
          onClick={() => void save()}
        >
          Review assignment
        </Button>
        {several ? (
          <span role="status">
            {refusal.text.replace(/ Group assignments\.$/, '')}{' '}
            <Link to="/devices/groups/assignments">Group assignments</Link>.
          </span>
        ) : null}
        {message === null ? null : (
          <span role={message.tone === 'fail' ? 'alert' : 'status'}>
            {message.text}
          </span>
        )}
      </div>
      {confirmation === null ? null : (
        <ConfirmWithBlastRadius
          open
          title={
            selectedAll
              ? 'Confirm All devices assignment'
              : 'Confirm group assignment'
          }
          actionLabel="Publish assignment"
          object={{
            kind: 'Target',
            name: groupNamesLabel(choices.groups, [...included]),
          }}
          blastRadius={`${confirmation.counts.included} included, ${confirmation.counts.add} new, ${confirmation.counts.change} changed and ${confirmation.counts.withdraw} withdrawn in this preview.`}
          impact={{
            kind: 'fleet-change',
            description:
              'Publish the reviewed group changes. Device exceptions take precedence over exclusions and inclusions.',
          }}
          busy={working}
          confirmDisabled={
            !canEdit || several || standingGroupsWithheld || legacyFleetInUse
          }
          onCancel={() => setConfirmation(null)}
          onConfirm={() => void confirm()}
        >
          <p>
            Excluded groups · {groupNamesLabel(choices.groups, [...excluded])}
          </p>
          <p>
            {confirmation.counts.excluded} excluded ·{' '}
            {confirmation.counts.unknown} unknown ·{' '}
            {confirmation.counts.conflicting} conflicting ·{' '}
            {confirmation.counts.unchanged} unchanged
          </p>
          {existing && Object.keys(existing.exceptions).length > 0 ? (
            <ExceptionList
              devices={choices.devices}
              exceptions={existing.exceptions}
            />
          ) : null}
          <p>
            Previewed{' '}
            <Timestamp value={{ kind: 'rfc3339', value: confirmation.asOf }} />.
            Expires{' '}
            <Timestamp
              value={{ kind: 'rfc3339', value: confirmation.expiresAt }}
            />
            . Cancel and review again if membership changes.
          </p>
        </ConfirmWithBlastRadius>
      )}
      {payloadKind !== null && reached !== null ? (
        <PublishedGroupOverlap
          target={{
            payloadKind,
            sourceId,
            include: reached,
            exclude: [...excluded],
            exceptions: Object.keys(existing?.exceptions ?? {}).length > 0,
          }}
        />
      ) : null}
    </fieldset>
  )
}
