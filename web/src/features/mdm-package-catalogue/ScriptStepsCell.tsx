import { useRef, useState } from 'react'
import { OwnerApiError } from '../../admin-api'
import { Button, Dialog, Timestamp } from '../../components'
import { StreamBlock } from '../managed-scripts/StreamBlock'
import { scriptStepText } from './assignment-presentation'
import type {
  ScriptOutput,
  ScriptStage,
  ScriptStep,
  ScriptStepState,
} from './package-catalogue-api'

const stageText: Readonly<Record<ScriptStage, string>> = {
  'pre-install': 'Before install',
  'post-install': 'After install',
  uninstall: 'Uninstall',
}

// The Mac sent a result, so there may be output to read.
const reported: ReadonlySet<ScriptStepState> = new Set<ScriptStepState>([
  'passed',
  'failed',
  'timed-out',
  'signalled',
  'interrupted',
  'interpreter-unavailable',
  'start-failed',
])

/** The latest run of each script around a package on one Mac. */
export function ScriptStepsCell({
  steps,
  enrolmentId,
  canRetry = false,
  busy = false,
  onRetry,
  readOutput,
}: {
  readonly steps: readonly ScriptStep[]
  readonly enrolmentId: string
  readonly canRetry?: boolean
  readonly busy?: boolean
  readonly onRetry?: (step: ScriptStep) => void
  /** Absent when this person may not read script output. */
  readonly readOutput?: (step: ScriptStep) => Promise<ScriptOutput>
}) {
  const [shown, setShown] = useState<{
    readonly step: ScriptStep
    readonly output: ScriptOutput | 'loading' | 'absent' | 'failed'
  } | null>(null)
  const latest = useRef(0)
  const open = async (step: ScriptStep) => {
    if (readOutput === undefined) return
    const read = ++latest.current
    setShown({ step, output: 'loading' })
    let output: ScriptOutput | 'absent' | 'failed'
    try {
      output = await readOutput(step)
    } catch (error) {
      output =
        error instanceof OwnerApiError && error.status === 404
          ? 'absent'
          : 'failed'
    }
    if (read === latest.current) setShown({ step, output })
  }
  const close = () => {
    latest.current += 1
    setShown(null)
  }
  if (steps.length === 0) return 'None run'
  return (
    <>
      {steps.map((step) => (
        <div key={step.id}>
          {stageText[step.stage]}: {scriptStepText(step)}{' '}
          <Timestamp
            value={{ kind: 'rfc3339', value: step.endedAt ?? step.queuedAt }}
          />{' '}
          {readOutput !== undefined && reported.has(step.state) ? (
            <Button variant="secondary" onClick={() => void open(step)}>
              View output
              <span className="sr-only">
                {' '}
                of the {step.stage} script for enrolment {enrolmentId}
              </span>
            </Button>
          ) : null}
          {canRetry && step.retryable ? (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => onRetry?.(step)}
            >
              Retry script
              <span className="sr-only"> for enrolment {enrolmentId}</span>
            </Button>
          ) : null}
        </div>
      ))}
      <Dialog
        open={shown !== null}
        title={
          shown === null
            ? 'Script output'
            : `Script output: ${stageText[shown.step.stage].toLowerCase()}`
        }
        portal
        onClose={close}
      >
        {shown === null ? null : shown.output === 'loading' ? (
          <p role="status">Loading the output.</p>
        ) : shown.output === 'absent' ? (
          <p>This output is no longer kept.</p>
        ) : shown.output === 'failed' ? (
          <>
            <p role="alert">The output could not be read. Try again.</p>
            <Button
              type="button"
              variant="secondary"
              onClick={() => void open(shown.step)}
            >
              Try again
            </Button>
          </>
        ) : (
          <>
            <p>{scriptStepText(shown.step)}</p>
            <StreamBlock label="Standard output" stream={shown.output.stdout} />
            <StreamBlock label="Standard error" stream={shown.output.stderr} />
          </>
        )}
      </Dialog>
    </>
  )
}
