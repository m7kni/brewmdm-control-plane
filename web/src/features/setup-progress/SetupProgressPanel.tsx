import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Link } from 'react-router'
import {
  Badge,
  Button,
  DataErrorState,
  DataLoadingState,
  Panel,
  Table,
  Timestamp,
} from '../../components'
import type {
  SetupProgress,
  SetupProgressAPI,
  SetupTask,
} from './setup-progress-api'
import {
  nextStepHref,
  nextStepText,
  sequenceStateLabels,
  sequenceStateTones,
  sequenceStepDetail,
  sequenceStepLabels,
  stateLabels,
  stateTones,
  taskDetail,
  taskLabels,
} from './setup-progress-model'

export interface SetupProgressPanelProps {
  readonly api: SetupProgressAPI
  /** A device record of either source; the panel is keyed by it. */
  readonly source: 'enrolment' | 'agent'
  readonly id: string
  /** A fresh record snapshot also refreshes its setup evidence. */
  readonly recordSnapshot: object
}

type Read =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'absent' }
  | { readonly kind: 'ready'; readonly progress: SetupProgress }

/**
 * The expected setup tasks of one Mac. Every read asks the server again, so a
 * reopened record shows the enrolment's current progress.
 */
export function SetupProgressPanel({
  api,
  source,
  id,
  recordSnapshot,
}: SetupProgressPanelProps) {
  const [read, setRead] = useState<Read>({ kind: 'loading' })
  const [refreshing, setRefreshing] = useState(false)
  const active = useRef<{ live: boolean; revision: number } | null>(null)
  const load = useCallback(async () => {
    const current = active.current
    if (!current?.live) return
    const request = ++current.revision
    const latest = () => current.live && request === current.revision
    setRefreshing(true)
    try {
      const progress =
        source === 'enrolment'
          ? await api.forEnrolment(id)
          : await api.forDevice(id)
      if (latest())
        setRead(
          progress === null ? { kind: 'absent' } : { kind: 'ready', progress },
        )
    } catch {
      if (latest()) setRead({ kind: 'failed' })
    } finally {
      if (latest()) setRefreshing(false)
    }
  }, [api, source, id])
  useEffect(() => {
    const current = { live: true, revision: 0 }
    active.current = current
    void Promise.resolve().then(() => {
      if (current.live) return load()
    })
    return () => {
      current.live = false
    }
  }, [load, recordSnapshot])
  // An agent device with no Mac enrolment has no setup tasks to show, and the
  // record must not flash a panel that then goes away.
  if (read.kind === 'absent' || (read.kind === 'loading' && source === 'agent'))
    return null
  return (
    <SetupProgressView
      read={read}
      refreshing={refreshing}
      onRefresh={() => void load()}
    />
  )
}

export function SetupProgressView({
  read,
  refreshing,
  onRefresh,
}: {
  readonly read: Exclude<Read, { readonly kind: 'absent' }>
  readonly refreshing: boolean
  readonly onRefresh: () => void
}) {
  const headingId = useId()
  return (
    <Panel>
      <section aria-labelledby={headingId}>
        <h2 id={headingId}>Setup tasks</h2>
        {read.kind === 'ready' ? (
          <TaskSummary tasks={read.progress.tasks} />
        ) : null}
        <p>
          What this Mac is expected to finish, from evidence of its current
          enrolment. Enrolment alone completes nothing else, and software is
          done only once the expected version is observed.
        </p>
        {read.kind === 'loading' ? (
          <DataLoadingState label="Loading setup tasks" rows={4} />
        ) : read.kind === 'failed' ? (
          <DataErrorState
            subject="setup tasks"
            unchanged="Nothing is shown until they load."
            action={
              <Button variant="secondary" onClick={onRefresh}>
                Retry setup tasks
              </Button>
            }
          />
        ) : (
          <>
            <SetupTasks progress={read.progress} />
            {read.progress.homebrewSequence === null ? null : (
              <HomebrewSequence steps={read.progress.homebrewSequence} />
            )}
            <p>
              {read.progress.generationStartedAt === null ? (
                'Enrolment start unknown.'
              ) : (
                <>
                  This enrolment began{' '}
                  <Timestamp
                    value={{
                      kind: 'rfc3339',
                      value: read.progress.generationStartedAt,
                    }}
                  />
                  .
                </>
              )}{' '}
              Last contact with management{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: read.progress.lastContactAt }}
              />
              .
            </p>
            <Button
              variant="secondary"
              disabled={refreshing}
              onClick={onRefresh}
            >
              Refresh setup tasks
            </Button>
          </>
        )}
      </section>
    </Panel>
  )
}

function TaskSummary({ tasks }: { readonly tasks: readonly SetupTask[] }) {
  const outstanding = tasks.filter(
    ({ state }) => state !== 'done' && state !== 'not-required',
  )
  if (!outstanding.length) return null
  return (
    <p>
      <strong>Still to check</strong> ·{' '}
      {outstanding
        .map(
          ({ task, state }) =>
            taskLabels[task] + ' (' + stateLabels[state] + ')',
        )
        .join(' · ')}
    </p>
  )
}

function SetupTasks({ progress }: { readonly progress: SetupProgress }) {
  return (
    <Table
      caption="Setup tasks"
      rows={progress.tasks}
      rowKey={(row) => row.task}
      columns={[
        {
          key: 'task',
          header: 'Task',
          primary: true,
          render: (row) => taskLabels[row.task],
        },
        {
          key: 'state',
          header: 'State',
          render: (row) => (
            <Badge tone={stateTones[row.state]}>{stateLabels[row.state]}</Badge>
          ),
        },
        {
          key: 'reason',
          header: 'Evidence',
          render: (row) => taskDetail(row),
        },
        {
          key: 'evidencedAt',
          header: 'Evidence time',
          render: (row) =>
            row.evidencedAt === null ? (
              'No evidence yet'
            ) : (
              <Timestamp value={{ kind: 'rfc3339', value: row.evidencedAt }} />
            ),
        },
        {
          key: 'nextStep',
          header: 'Next step',
          render: (row) => <NextStep row={row} progress={progress} />,
        },
      ]}
    />
  )
}

/** Where the Mac is in preparation, Homebrew and agent, and why a step waits. */
function HomebrewSequence({
  steps,
}: {
  readonly steps: NonNullable<SetupProgress['homebrewSequence']>
}) {
  return (
    <Table
      caption="Homebrew sequence"
      rows={steps}
      rowKey={(row) => row.step}
      columns={[
        {
          key: 'step',
          header: 'Step',
          primary: true,
          render: (row) => sequenceStepLabels[row.step],
        },
        {
          key: 'state',
          header: 'State',
          render: (row) => (
            <Badge tone={sequenceStateTones[row.state]}>
              {sequenceStateLabels[row.state]}
            </Badge>
          ),
        },
        {
          key: 'reason',
          header: 'Evidence',
          render: (row) => sequenceStepDetail(row),
        },
        {
          key: 'observedAt',
          header: 'Evidence time',
          render: (row) =>
            row.observedAt === null ? (
              'No evidence yet'
            ) : (
              <Timestamp value={{ kind: 'rfc3339', value: row.observedAt }} />
            ),
        },
      ]}
    />
  )
}

function NextStep({
  row,
  progress,
}: {
  readonly row: SetupTask
  readonly progress: SetupProgress
}) {
  const href = nextStepHref(row.nextStep, progress, useCapabilities())
  const text =
    row.state === 'expired' && row.nextStep === 'review-catalogue'
      ? 'Check the package and its assignment before retrying.'
      : row.state === 'expired' && row.nextStep === 'review-delivery'
        ? 'Review the signed package delivery before retrying.'
        : nextStepText[row.nextStep]
  return href === null ? <>{text}</> : <Link to={href}>{text}</Link>
}
