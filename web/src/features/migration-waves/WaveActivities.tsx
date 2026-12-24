import { useEffect, useRef, useState } from 'react'
import { Input } from '@m7kni/ui'

import {
  Button,
  ConfirmWithBlastRadius,
  Field,
  Panel,
  Timestamp,
} from '../../components'
import type {
  MigrationWaveDetail,
  MigrationWavesAPI,
  WaveActivityType,
} from './migration-waves-api'
import {
  devicesText,
  localDateTime,
  obstacleLabels,
  waveActivityReport,
} from './migration-waves-text'
import {
  deadlineProblem,
  deadlineRule,
  deadlineWindow,
  runWaveActivity,
  type WaveActivityRun,
} from './wave-activity'

const actions = {
  schedule: {
    label: 'Schedule migration',
    title: 'Schedule the migration of this wave?',
    description:
      'Apple will be asked to assign these devices to this service and set their migration deadline. Their users are then asked to move, and at the deadline the move is forced.',
  },
  'change-deadline': {
    label: 'Change deadline',
    title: 'Change the migration deadline of this wave?',
    description:
      'Apple will be asked to give every device with a pending migration this deadline. Moving it earlier can remove the user’s option to defer.',
  },
  cancel: {
    label: 'Cancel migration',
    title: 'Cancel the migration of this wave?',
    description:
      'Apple will be asked to stop the pending migrations. A device that has already started may still move.',
  },
} as const satisfies Record<WaveActivityType, object>

/** Schedule, reschedule or cancel every device of a wave that is ready for it. */
export function WaveActivities({
  wave,
  serverId,
  api,
  onChanged,
}: {
  readonly wave: MigrationWaveDetail
  readonly serverId: string
  readonly api: MigrationWavesAPI
  readonly onChanged: () => void
}) {
  const [confirming, setConfirming] = useState<WaveActivityType | null>(null)
  const [finished, setFinished] = useState<WaveActivityRun | null>(null)
  const { items, schedulable, manageable } = wave.readiness
  const unconfirmed =
    wave.reasons.find((row) => row.reason === 'apple-request-unconfirmed')
      ?.count ?? 0
  const blocked = items.some((item) => item.status === 'blocker')
  const button = (type: WaveActivityType, disabled: boolean) => (
    <Button
      variant="secondary"
      disabled={disabled}
      onClick={() => {
        setFinished(null)
        setConfirming(type)
      }}
    >
      {actions[type].label}
    </Button>
  )
  return (
    <Panel>
      <h2>Apple Business</h2>
      {unconfirmed > 0 ? (
        <div role="status">
          <p>
            {devicesText(unconfirmed)}{' '}
            {unconfirmed === 1
              ? 'has an unconfirmed request'
              : 'have unconfirmed requests'}
            . Check these devices in Apple Business before trying again. BrewMDM
            holds them until a later sync shows their status. Checking the
            latest sync here sends no migration request.
          </p>
          <Button variant="secondary" onClick={onChanged}>
            Check synced Apple results
          </Button>
        </div>
      ) : null}
      <p>
        {devicesText(schedulable.available)} can be scheduled now, and{' '}
        {devicesText(manageable.available)} can have a pending migration changed
        or cancelled.
      </p>
      {blocked ? (
        <p>Fix the blockers in Readiness before you schedule this wave.</p>
      ) : null}
      <div className="flex flex-wrap gap-3">
        {button('schedule', blocked || schedulable.available === 0)}
        {button('change-deadline', manageable.available === 0)}
        {button('cancel', manageable.available === 0)}
      </div>
      {finished === null ? null : <WaveActivityReport run={finished} />}
      {confirming === null ? null : (
        <WaveActivityConfirmation
          type={confirming}
          wave={wave}
          serverId={serverId}
          api={api}
          onCancel={() => setConfirming(null)}
          onFinished={(run) => {
            setConfirming(null)
            setFinished(run)
            onChanged()
          }}
        />
      )}
    </Panel>
  )
}

export function WaveActivityReport({ run }: { readonly run: WaveActivityRun }) {
  return (
    <div role="status">
      {waveActivityReport(run).map((line) => (
        <p key={line}>{line}</p>
      ))}
      {run.skipped.length === 0 ? null : (
        <>
          <p>Left out:</p>
          <ul>
            {run.skipped.map(({ reason, count }) => (
              <li key={reason}>
                {obstacleLabels[reason]}: {count}
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  )
}

export function WaveActivityConfirmation({
  type,
  wave,
  serverId,
  api,
  onCancel,
  onFinished,
}: {
  readonly type: WaveActivityType
  readonly wave: MigrationWaveDetail
  readonly serverId: string
  readonly api: MigrationWavesAPI
  readonly onCancel: () => void
  readonly onFinished: (run: WaveActivityRun) => void
}) {
  const [draft, setDraft] = useState(localDateTime(wave.plannedDeadline))
  // The window is measured from the last edit; the server has the last word.
  const [now, setNow] = useState(() => Date.now())
  const [progress, setProgress] = useState<string | null>(null)
  const busy = progress !== null
  // Leaving the page ends the run after the batch that is on its way.
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])
  const needsDeadline = type !== 'cancel'
  const at = new Date(draft)
  const deadline =
    needsDeadline && Number.isFinite(at.getTime()) ? at.toISOString() : null
  const { earliest, latest } = deadlineWindow(now)
  const problem = deadline === null ? null : deadlineProblem(at.getTime(), now)
  const { schedulable, manageable } = wave.readiness
  const count = (type === 'schedule' ? schedulable : manageable).available
  const confirm = async () => {
    setProgress('Asking Apple.')
    const run = await runWaveActivity(
      () =>
        api.submitActivity(wave.id, {
          type,
          deadline,
          confirmedServerId: serverId,
          expectedRevision: wave.revision,
        }),
      (accepted, remaining) =>
        setProgress(
          `Apple accepted ${devicesText(accepted)}. Remaining: ${remaining}.`,
        ),
      () => mounted.current,
    )
    if (mounted.current) onFinished(run)
  }
  return (
    <ConfirmWithBlastRadius
      open
      title={actions[type].title}
      actionLabel={actions[type].label}
      object={{ kind: 'Apple Business service', name: serverId }}
      blastRadius={`${devicesText(count)} in the wave ${wave.name}.`}
      impact={{ kind: 'fleet-change', description: actions[type].description }}
      busy={busy}
      confirmDisabled={needsDeadline && (deadline === null || problem !== null)}
      onCancel={onCancel}
      onConfirm={() => void confirm()}
    >
      {needsDeadline ? (
        <>
          <Field
            id="migration-wave-activity-deadline"
            label="Deadline (local time)"
            hint={`${deadlineRule} Keep it within 30 days when apps purchased in volume are involved.`}
          >
            <Input
              type="datetime-local"
              required
              min={localDateTime(earliest)}
              max={localDateTime(latest)}
              value={draft}
              disabled={busy}
              onChange={(event) => {
                setNow(Date.now())
                setDraft(event.target.value)
              }}
            />
          </Field>
          {problem === null || busy ? null : <p role="alert">{problem}</p>}
          {deadline === null ? null : (
            <p>
              Deadline:{' '}
              <Timestamp value={{ kind: 'rfc3339', value: deadline }} />
            </p>
          )}
        </>
      ) : null}
      {progress === null ? null : <p role="status">{progress}</p>}
    </ConfirmWithBlastRadius>
  )
}
