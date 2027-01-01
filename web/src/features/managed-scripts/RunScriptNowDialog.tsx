import type { ReactNode } from 'react'
import { Input, NativeSelect } from '@m7kni/ui'
import { useEffect, useId, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { ConfirmWithBlastRadius, Field } from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  canRunNowAs,
  createManagedScriptsApiClient,
  managedScriptLimits,
  parseFutureStartTime,
  runNowNotice,
  runRequestSummary,
  runsOnMacs,
  type ManagedScriptRunRequest,
  type ManagedScriptSummary,
  type ManagedScriptsApiClient,
} from './managed-scripts-api'

const defaultClient = createManagedScriptsApiClient()
const runNowWindowHours = Math.round(
  managedScriptLimits.runNowWindowSeconds / 3600,
)

export type RunTimingMode = 'now' | 'scheduled'

export function RunTimingFields({
  mode,
  startAt,
  disabled = false,
  onModeChange,
  onStartAtChange,
}: {
  readonly mode: RunTimingMode
  readonly startAt: string
  readonly disabled?: boolean
  readonly onModeChange: (mode: RunTimingMode) => void
  readonly onStartAtChange: (value: string) => void
}) {
  const modeId = useId()
  const startId = useId()
  return (
    <div style={{ display: 'grid', gap: 'var(--space-2)' }}>
      <Field id={modeId} label="When to run">
        <NativeSelect
          value={mode}
          disabled={disabled}
          onChange={(event) =>
            onModeChange(event.target.value as RunTimingMode)
          }
        >
          <option value="now">Run now</option>
          <option value="scheduled">Schedule for later</option>
        </NativeSelect>
      </Field>
      {mode === 'scheduled' ? (
        <Field
          id={startId}
          label="Start time (viewer local time)"
          hint={`Macs cannot receive this run before the start time. It expires ${runNowWindowHours} hours after that time and can be cancelled before handoff.`}
        >
          <Input
            type="datetime-local"
            value={startAt}
            disabled={disabled}
            required
            onChange={(event) => onStartAtChange(event.target.value)}
          />
        </Field>
      ) : null}
    </div>
  )
}

export interface RunScriptTargetDevice {
  readonly id: string
  readonly name: string
}

export type FixedRunScript = Pick<
  ManagedScriptSummary,
  | 'id'
  | 'name'
  | 'latestRevision'
  | 'interpreter'
  | 'executionContext'
  | 'latestRevisionApproved'
> & { readonly archivedAt?: string | null }

interface RunScriptNowDialogProps {
  readonly open: boolean
  readonly devices: readonly RunScriptTargetDevice[]
  readonly skippedCount?: number
  readonly reviewNotes?: ReactNode
  readonly fixedScript?: FixedRunScript
  readonly sourceRevision?: number
  readonly portal?: boolean
  readonly client?: Pick<ManagedScriptsApiClient, 'runNow'> &
    Partial<Pick<ManagedScriptsApiClient, 'list'>>
  readonly onClose: () => void
  readonly onQueued: (
    message: string,
    details?: {
      readonly script: FixedRunScript
      readonly requests: readonly ManagedScriptRunRequest[]
    },
  ) => void
}

/**
 * Picks a script and queues an immediate one-off run on one Mac or a selection
 * of Macs. Fetches the script list only while open.
 */
export function RunScriptNowDialog(props: RunScriptNowDialogProps) {
  return props.open ? <OpenRunScriptNowDialog {...props} /> : null
}

function OpenRunScriptNowDialog({
  devices,
  skippedCount = 0,
  reviewNotes,
  fixedScript,
  sourceRevision,
  portal = false,
  client = defaultClient,
  onClose,
  onQueued,
}: RunScriptNowDialogProps) {
  const selectId = useId()
  const { hasFleetCapability } = useCapabilities()
  const canManage = hasFleetCapability('scripts.manage')
  const [scripts, setScripts] = useState<readonly ManagedScriptSummary[]>([])
  const [loading, setLoading] = useState(
    fixedScript === undefined && client.list !== undefined,
  )
  const [loadError, setLoadError] = useState(
    fixedScript === undefined && client.list === undefined
      ? 'Scripts could not be loaded.'
      : '',
  )
  const [selectedId, setSelectedId] = useState(fixedScript?.id ?? '')
  const [timingMode, setTimingMode] = useState<RunTimingMode>('now')
  const [startAtLocal, setStartAtLocal] = useState('')
  const [busy, setBusy] = useState(false)
  const [submitError, setSubmitError] = useState('')

  useEffect(() => {
    const listScripts = client.list
    if (fixedScript !== undefined || listScripts === undefined) return
    const controller = new AbortController()
    void listScripts(controller.signal)
      .then((result) => {
        if (controller.signal.aborted) return
        const available = result.items.filter((item) =>
          canRunNowAs(item, canManage),
        )
        setScripts(available)
        setSelectedId((current) =>
          available.some((item) => item.id === current)
            ? current
            : (available[0]?.id ?? ''),
        )
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return
        setLoadError(
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error)
            : 'Scripts could not be loaded.',
        )
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [canManage, client, fixedScript])

  const archived =
    fixedScript !== undefined &&
    fixedScript.archivedAt !== undefined &&
    fixedScript.archivedAt !== null
  const chosen =
    fixedScript === undefined
      ? (scripts.find((item) => item.id === selectedId) ?? null)
      : !archived && canRunNowAs(fixedScript, canManage)
        ? fixedScript
        : null
  const fixedScriptRefusal =
    fixedScript === undefined
      ? null
      : archived
        ? 'This script is archived and can no longer be run.'
        : !runsOnMacs(fixedScript)
          ? 'Macs no longer run this script. Publish a new revision and choose who it runs as.'
          : !canManage && !fixedScript.latestRevisionApproved
            ? `Revision r${fixedScript.latestRevision} is not approved, so you cannot run it yet. An Owner or Admin can approve it.`
            : null
  const displayedScript = chosen ?? fixedScript ?? null
  const overLimit = devices.length > managedScriptLimits.runNowDevices

  async function submit() {
    if (chosen === null || devices.length === 0 || overLimit || busy) return
    let startsAt: string | undefined
    if (timingMode === 'scheduled') {
      const parsed = parseFutureStartTime(startAtLocal)
      if ('error' in parsed) {
        setSubmitError(parsed.error)
        return
      }
      startsAt = parsed.iso
    }
    setBusy(true)
    setSubmitError('')
    try {
      const response = await client.runNow(
        chosen.id,
        devices.map((device) => device.id),
        chosen.latestRevision,
        startsAt,
      )
      onQueued(runRequestSummary(chosen, response.requests), {
        script: chosen,
        requests: response.requests,
      })
      onClose()
    } catch (error: unknown) {
      setSubmitError(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'The script run could not be queued.',
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <ConfirmWithBlastRadius
      open
      portal={portal}
      title={
        fixedScript !== undefined && displayedScript !== null
          ? devices.length === 1
            ? `Run "${displayedScript.name}" (r${displayedScript.latestRevision}) on ${devices[0]?.name ?? 'this Mac'}?`
            : `Run "${displayedScript.name}" (r${displayedScript.latestRevision}) on ${devices.length} Macs?`
          : devices.length === 1
            ? `Run a script now on ${devices[0]?.name ?? 'this Mac'}?`
            : `Run a script now on ${devices.length} Macs?`
      }
      actionLabel={timingMode === 'scheduled' ? 'Schedule run' : 'Run now'}
      object={{
        kind:
          displayedScript === null
            ? 'Managed script'
            : `Script (r${displayedScript.latestRevision})`,
        name: displayedScript?.name ?? 'No script chosen',
      }}
      blastRadius={
        chosen !== null
          ? `Queues a request to run revision r${chosen.latestRevision} on ${devices.length} active ${devices.length === 1 ? 'Mac' : 'Macs'}.${skippedCount === 0 ? '' : ` ${skippedCount} checked ${skippedCount === 1 ? 'device is' : 'devices are'} not active Macs with the agent and ${skippedCount === 1 ? 'is' : 'are'} left out.`}`
          : `Queues a request to run the latest revision on ${devices.length} active ${devices.length === 1 ? 'Mac' : 'Macs'}.${skippedCount === 0 ? '' : ` ${skippedCount} checked ${skippedCount === 1 ? 'device is' : 'devices are'} not active Macs with the agent and ${skippedCount === 1 ? 'is' : 'are'} left out.`}`
      }
      impact={{
        kind: 'fleet-change',
        description: runNowNotice(canManage, displayedScript?.executionContext),
      }}
      busy={busy}
      confirmDisabled={
        chosen === null || devices.length === 0 || overLimit || loading
      }
      onCancel={onClose}
      onConfirm={() => void submit()}
    >
      {reviewNotes}
      {fixedScript === undefined ? (
        <Field
          id={selectId}
          label="Script"
          error={loadError || undefined}
          hint={loading ? 'Loading active scripts…' : undefined}
        >
          <NativeSelect
            value={selectedId}
            disabled={busy || loading || scripts.length === 0}
            onChange={(event) => setSelectedId(event.target.value)}
          >
            {scripts.length === 0 ? (
              <option value="">
                {canManage ? 'No scripts available' : 'No approved scripts'}
              </option>
            ) : null}
            {scripts.map((script) => (
              <option key={script.id} value={script.id}>
                {script.name} (r{script.latestRevision}, {script.interpreter})
              </option>
            ))}
          </NativeSelect>
        </Field>
      ) : null}

      {sourceRevision !== undefined &&
      displayedScript !== null &&
      sourceRevision !== displayedScript.latestRevision ? (
        <p className="ui-text-secondary">
          The failed run used r{sourceRevision}; this queues the current
          revision r{displayedScript.latestRevision}.
        </p>
      ) : null}

      {fixedScriptRefusal === null ? null : (
        <p className="ui-text-danger" role="alert">
          {fixedScriptRefusal}
        </p>
      )}

      {overLimit ? (
        <p className="ui-text-danger" role="alert">
          Select at most {managedScriptLimits.runNowDevices} Macs per Run now
          request.
        </p>
      ) : null}

      <RunTimingFields
        mode={timingMode}
        startAt={startAtLocal}
        disabled={busy || chosen === null}
        onModeChange={(nextMode) => {
          setTimingMode(nextMode)
          setSubmitError('')
        }}
        onStartAtChange={(nextValue) => {
          setStartAtLocal(nextValue)
          setSubmitError('')
        }}
      />

      <ul aria-label="Target Macs for this script run">
        {devices.map((device) => (
          <li key={device.id}>
            {device.name} <code>{device.id}</code>
          </li>
        ))}
      </ul>

      {submitError === '' ? null : (
        <p className="ui-text-danger" role="alert">
          {submitError}
        </p>
      )}
    </ConfirmWithBlastRadius>
  )
}
