import { useEffect, useState, type FormEvent } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router'
import { Input, NativeSelect } from '@m7kni/ui'
import limits from '../../../../api/cohort-limits.v1.json' with { type: 'json' }
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, PageHeader, Table, Timestamp } from '../../components'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import * as cohort from '../mdm-cohorts/cohort-api'

const path = '/library/configuration/rollouts'

const statusLabels: Record<cohort.Rollout['status'], string> = {
  monitoring: 'Monitoring canary',
  'approval-needed': 'Awaiting approval',
  halted: 'Halted',
  expanded: 'Expansion started',
}

const haltLabels: Record<NonNullable<cohort.Rollout['haltReason']>, string> = {
  'failure-rate': 'Canary failures exceeded the approved threshold.',
  'scope-changed':
    'The approved configuration revision or device scope changed.',
  'authority-lost':
    'The person who approved scheduled expansion no longer has access.',
}

type View =
  | { kind: 'loading' | 'failed' }
  | { kind: 'list'; page: Awaited<ReturnType<typeof cohort.listRollouts>> }
  | { kind: 'detail'; rollout: Awaited<ReturnType<typeof cohort.readRollout>> }

export function ConfigurationRolloutsPage() {
  const { hasFleetCapability, hasAdministrativeCapability } = useCapabilities()
  const canRead = hasFleetCapability('operations.read', 'fleet.read')
  const canApprove = hasAdministrativeCapability(
    'operations.create',
    'operations.read',
    'fleet.read',
  )
  const { key } = useLocation()
  return (
    <RolloutView
      key={`${key}:${canRead}:${canApprove}`}
      canRead={canRead}
      canApprove={canApprove}
    />
  )
}

function RolloutView({
  canRead,
  canApprove,
}: {
  readonly canRead: boolean
  readonly canApprove: boolean
}) {
  const [parameters, setParameters] = useSearchParams()
  const id = parameters.get('rollout')
  const halted = parameters.get('status') === 'halted'
  const planning = canApprove && parameters.get('new') === '1'
  const [view, setView] = useState<View>({ kind: 'loading' })
  const [revision, setRevision] = useState(0)
  const [approving, setApproving] = useState(false)
  const [approvalError, setApprovalError] = useState(false)

  useEffect(() => {
    if (!canRead || planning) return
    let live = true
    const load =
      id === null
        ? cohort
            .listRollouts(halted)
            .then((page): View => ({ kind: 'list', page }))
        : cohort
            .readRollout(id)
            .then((rollout): View => ({ kind: 'detail', rollout }))
    void load
      .then((data) => {
        if (live) setView(data)
      })
      .catch(() => {
        if (live) setView({ kind: 'failed' })
      })
    return () => {
      live = false
    }
  }, [canRead, halted, id, planning, revision])

  function refresh() {
    setView({ kind: 'loading' })
    setApprovalError(false)
    setRevision((n) => n + 1)
  }

  async function approve() {
    if (id === null || approving) return
    setApprovalError(false)
    setApproving(true)
    try {
      await cohort.approveRollout(id)
      refresh()
    } catch {
      setApprovalError(true)
    } finally {
      setApproving(false)
    }
  }

  return (
    <>
      <PageHeader
        title={
          planning ? 'Plan a configuration rollout' : 'Configuration rollouts'
        }
        actions={
          canRead && (id !== null || planning || halted) ? (
            <Button variant="secondary" href={path}>
              All rollouts
            </Button>
          ) : canApprove ? (
            <Button href={`${path}?new=1`}>Plan a rollout</Button>
          ) : undefined
        }
      />
      <div className="flex flex-col gap-4 px-6 py-4">
        {!canRead ? (
          <p>
            You need fleet-wide configuration and operations access to view
            rollouts.
          </p>
        ) : planning ? (
          <PlanRollout
            sourceId={parameters.get('sourceId')}
            onStarted={(next) => setParameters({ rollout: next.id })}
          />
        ) : view.kind === 'loading' ? (
          <p role="status">Loading rollouts…</p>
        ) : view.kind === 'failed' ? (
          <div role="alert">
            <p>Could not read configuration rollouts.</p>
            <Button variant="secondary" onClick={refresh}>
              Try again
            </Button>
          </div>
        ) : view.kind === 'list' ? (
          <>
            {halted ? (
              <h2>Halted rollouts</h2>
            ) : view.page.haltedCount > 0 ? (
              <Link to={`${path}?status=halted`}>
                Halted rollouts ({view.page.haltedCount})
              </Link>
            ) : null}
            <Table
              caption="Configuration rollouts"
              rows={view.page.items}
              rowKey={(row) => row.id}
              empty={
                halted ? 'No halted rollouts.' : 'No configuration rollouts.'
              }
              columns={[
                {
                  key: 'configurationName',
                  header: 'Configuration',
                  render: (row) => (
                    <Link to={`${path}?rollout=${encodeURIComponent(row.id)}`}>
                      {row.configurationName}
                    </Link>
                  ),
                },
                {
                  key: 'status',
                  header: 'Status',
                  render: (row) => statusLabels[row.status],
                },
                {
                  key: 'advanceAfter',
                  header: 'Can expand after',
                  render: (row) => (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: row.advanceAfter }}
                    />
                  ),
                },
              ]}
            />
            {view.page.truncated ? (
              <p>Showing the most recent rollouts.</p>
            ) : null}
          </>
        ) : view.kind === 'detail' ? (
          <>
            <h2>{view.rollout.configurationName}</h2>
            <p role="status">
              {statusLabels[view.rollout.status]}
              {view.rollout.haltReason
                ? `. ${haltLabels[view.rollout.haltReason]}`
                : ''}
            </p>
            <p>
              {view.rollout.progression === 'approval'
                ? 'Requires approval after '
                : 'Scheduled to expand after '}
              <Timestamp
                value={{ kind: 'rfc3339', value: view.rollout.advanceAfter }}
              />{' '}
              if canary evidence is ready.
            </p>
            <div className="flex gap-3">
              <Button variant="secondary" onClick={refresh}>
                Refresh progress
              </Button>
              {canApprove && view.rollout.status === 'approval-needed' ? (
                <Button disabled={approving} onClick={() => void approve()}>
                  Approve expansion
                </Button>
              ) : null}
            </div>
            {approvalError ? (
              <p role="alert">
                Expansion could not be approved. Refresh progress and check that
                your sign-in is current.
              </p>
            ) : null}
            <Table
              caption="Device rollout progress"
              rows={view.rollout.targets}
              rowKey={(row) => row.enrolmentId}
              columns={[
                {
                  key: 'deviceId',
                  header: 'Device',
                  render: (row) => (
                    <Link
                      to={deviceRecordHref(
                        'enrolment',
                        row.enrolmentId,
                        'configuration',
                      )}
                    >
                      {row.name}
                    </Link>
                  ),
                },
                {
                  key: 'stage',
                  header: 'Stage',
                  render: (row) =>
                    row.stage === 'canary' ? 'Canary' : 'Expansion',
                },
                {
                  key: 'status',
                  header: 'Result',
                  render: (row) =>
                    ({
                      waiting: 'Waiting',
                      applied: 'Applied',
                      failed: 'Failed',
                    })[row.status],
                },
              ]}
            />
          </>
        ) : null}
      </div>
    </>
  )
}

function PlanRollout({
  sourceId,
  onStarted,
}: {
  readonly sourceId: string | null
  readonly onStarted: (rollout: cohort.Rollout) => void
}) {
  const [choices, setChoices] = useState<cohort.Choices | 'failed' | null>(null)
  const [source, setSource] = useState(sourceId ?? '')
  const [group, setGroup] = useState('')
  const [minutes, setMinutes] = useState('60')
  const [threshold, setThreshold] = useState(
    String(limits.rolloutFailurePercentMinimum),
  )
  const [progression, setProgression] =
    useState<cohort.RolloutProgression>('approval')
  const [review, setReview] = useState<{
    pilot: cohort.Preview
    final: cohort.Preview
  } | null>(null)
  const [working, setWorking] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let live = true
    void cohort
      .loadChoices()
      .then((result) => {
        if (live) setChoices(result)
      })
      .catch(() => {
        if (live) setChoices('failed')
      })
    return () => {
      live = false
    }
  }, [])

  if (choices === null)
    return <p role="status">Loading configurations and groups…</p>
  if (choices === 'failed')
    return <p role="alert">Could not load configurations and groups.</p>
  const sources = choices.sources.filter(
    (entry) =>
      (entry.kind === 'profile' || entry.kind === 'declaration') &&
      !choices.workloads.some((workload) => workload.sourceId === entry.id),
  )
  const selected = sources.find((entry) => entry.id === source)
  const groups = choices.groups.filter(
    (entry) => entry.id !== cohort.allMacOSDevices,
  )
  const pilotGroup = groups.find((entry) => entry.id === group)
  const canStart =
    review !== null &&
    [review.pilot, review.final].every(
      (preview) =>
        preview.publishable &&
        preview.counts.included > 0 &&
        preview.counts.included === preview.counts.add,
    )

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (working || selected === undefined || pilotGroup === undefined) return
    setWorking(true)
    setError('')
    try {
      if (review === null) {
        const workload = (
          includeGroups: string[],
          excludeGroups: string[],
        ): cohort.Workload => ({
          id: crypto.randomUUID(),
          kind: selected.kind,
          revision: '',
          sourceId: selected.id,
          roles: [],
          includeGroups,
          excludeGroups,
          exceptions: {},
        })
        const [pilot, final] = await Promise.all([
          cohort.preview([workload([pilotGroup.id], [])]),
          cohort.preview([workload([cohort.allMacOSDevices], [pilotGroup.id])]),
        ])
        setReview({ pilot, final })
      } else if (canStart) {
        onStarted(
          await cohort.startRollout({
            pilotPreviewId: review.pilot.id,
            finalPreviewId: review.final.id,
            waitMinutes: Number(minutes),
            maximumFailurePercent: Number(threshold),
            progression,
          }),
        )
      }
    } catch {
      setError(
        review === null
          ? 'Could not preview the rollout.'
          : 'Could not start this rollout. Check your sign-in and review the target previews again.',
      )
    } finally {
      setWorking(false)
    }
  }

  return (
    <form
      className="flex max-w-xl flex-col gap-4"
      onSubmit={(event) => void submit(event)}
    >
      <p>
        Choose an unassigned configuration. It goes to the canary group first.
        Expansion covers the remaining eligible Macs.
      </p>
      <fieldset
        className="flex flex-col gap-3"
        disabled={working || review !== null}
      >
        <label className="flex flex-col gap-2">
          Configuration
          <NativeSelect
            value={selected?.id ?? ''}
            onChange={(event) => setSource(event.currentTarget.value)}
            required
          >
            <option value="">Select a configuration</option>
            {sources.map((entry) => (
              <option key={entry.id} value={entry.id}>
                {entry.name}
              </option>
            ))}
          </NativeSelect>
        </label>
        <label className="flex flex-col gap-2">
          Canary group
          <NativeSelect
            value={group}
            onChange={(event) => setGroup(event.currentTarget.value)}
            required
          >
            <option value="">Select a group</option>
            {groups.map((entry) => (
              <option key={entry.id} value={entry.id}>
                {entry.name}
              </option>
            ))}
          </NativeSelect>
        </label>
        <label className="flex flex-col gap-2">
          Minimum wait in minutes
          <Input
            type="number"
            min={limits.rolloutWaitMinutesMinimum}
            max={limits.rolloutWaitMinutesMaximum}
            required
            value={minutes}
            onChange={(event) => setMinutes(event.currentTarget.value)}
          />
        </label>
        <label className="flex flex-col gap-2">
          Maximum canary failure percentage
          <Input
            type="number"
            min={limits.rolloutFailurePercentMinimum}
            max={limits.rolloutFailurePercentMaximum}
            required
            value={threshold}
            onChange={(event) => setThreshold(event.currentTarget.value)}
          />
        </label>
        <label className="flex flex-col gap-2">
          Expansion approval
          <NativeSelect
            value={progression}
            onChange={(event) =>
              setProgression(
                event.currentTarget.value === 'scheduled'
                  ? 'scheduled'
                  : 'approval',
              )
            }
          >
            <option value="approval">Wait for approval</option>
            <option value="scheduled">Authorise scheduled expansion</option>
          </NativeSelect>
        </label>
      </fieldset>
      {!choices.complete ? (
        <p>Some configurations or groups are omitted from the selection.</p>
      ) : null}
      {review !== null ? (
        <section aria-label="Review rollout">
          <p>
            {review.pilot.counts.included} canary{' '}
            {review.pilot.counts.included === 1 ? 'device' : 'devices'} in{' '}
            {pilotGroup?.name}.
          </p>
          <p>
            {review.final.counts.included} additional{' '}
            {review.final.counts.included === 1 ? 'device' : 'devices'} in
            expansion.
          </p>
          <p>
            {progression === 'scheduled'
              ? 'Expansion is authorised after the minimum wait and sufficient canary evidence.'
              : 'An Owner or Admin must approve expansion after the minimum wait and sufficient canary evidence.'}
          </p>
          {!canStart ? (
            <p role="alert">
              Both stages need eligible devices and a publishable preview with
              only new assignments.
            </p>
          ) : null}
        </section>
      ) : null}
      {error ? <p role="alert">{error}</p> : null}
      <div className="flex gap-3">
        {review !== null ? (
          <Button
            type="button"
            variant="secondary"
            disabled={working}
            onClick={() => {
              setReview(null)
              setError('')
            }}
          >
            Edit plan
          </Button>
        ) : null}
        <Button
          type="submit"
          disabled={working || (review !== null && !canStart)}
        >
          {review === null ? 'Preview stages' : 'Start canary'}
        </Button>
      </div>
    </form>
  )
}
