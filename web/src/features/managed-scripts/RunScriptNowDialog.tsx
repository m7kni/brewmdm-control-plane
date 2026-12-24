import { NativeSelect } from '@m7kni/ui'
import { useEffect, useId, useState } from 'react'
import { useCapability } from '../../auth/CapabilityContext'
import { ConfirmWithBlastRadius, Field } from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  canRunNowAs,
  createManagedScriptsApiClient,
  managedScriptLimits,
  runNowNotice,
  runRequestSummary,
  type ManagedScriptSummary,
  type ManagedScriptsApiClient,
} from './managed-scripts-api'

const defaultClient = createManagedScriptsApiClient()

export interface RunScriptTargetDevice {
  readonly id: string
  readonly name: string
}

interface RunScriptNowDialogProps {
  readonly open: boolean
  readonly devices: readonly RunScriptTargetDevice[]
  readonly skippedCount?: number
  readonly fixedScript?: Pick<
    ManagedScriptSummary,
    | 'id'
    | 'name'
    | 'latestRevision'
    | 'interpreter'
    | 'executionContext'
    | 'latestRevisionApproved'
  >
  readonly portal?: boolean
  readonly client?: Pick<ManagedScriptsApiClient, 'list' | 'runNow'>
  readonly onClose: () => void
  readonly onQueued: (message: string) => void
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
  fixedScript,
  portal = false,
  client = defaultClient,
  onClose,
  onQueued,
}: RunScriptNowDialogProps) {
  const selectId = useId()
  const canManage = useCapability('scripts.manage')
  const [scripts, setScripts] = useState<readonly ManagedScriptSummary[]>([])
  const [loading, setLoading] = useState(fixedScript === undefined)
  const [loadError, setLoadError] = useState('')
  const [selectedId, setSelectedId] = useState(fixedScript?.id ?? '')
  const [busy, setBusy] = useState(false)
  const [submitError, setSubmitError] = useState('')

  useEffect(() => {
    if (fixedScript !== undefined) return
    const controller = new AbortController()
    void client
      .list(controller.signal)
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

  const chosen =
    fixedScript === undefined
      ? (scripts.find((item) => item.id === selectedId) ?? null)
      : canRunNowAs(fixedScript, canManage)
        ? fixedScript
        : null
  const overLimit = devices.length > managedScriptLimits.runNowDevices

  async function submit() {
    if (chosen === null || devices.length === 0 || overLimit || busy) return
    setBusy(true)
    setSubmitError('')
    try {
      const response = await client.runNow(
        chosen.id,
        devices.map((device) => device.id),
        chosen.latestRevision,
      )
      onQueued(runRequestSummary(chosen, response.requests))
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
        devices.length === 1
          ? `Run a script now on ${devices[0]?.name ?? 'this Mac'}?`
          : `Run a script now on ${devices.length} Macs?`
      }
      actionLabel="Run now"
      object={{
        kind:
          chosen === null
            ? 'Managed script'
            : `Script (r${chosen.latestRevision})`,
        name: chosen?.name ?? 'No script chosen',
      }}
      blastRadius={`Queues a request to run the latest revision on ${devices.length} active ${devices.length === 1 ? 'Mac' : 'Macs'}.${skippedCount === 0 ? '' : ` ${skippedCount} checked ${skippedCount === 1 ? 'device is' : 'devices are'} not active Macs with the agent and ${skippedCount === 1 ? 'is' : 'are'} left out.`}`}
      impact={{
        kind: 'fleet-change',
        description: runNowNotice(canManage, chosen?.executionContext),
      }}
      busy={busy}
      confirmDisabled={
        chosen === null || devices.length === 0 || overLimit || loading
      }
      onCancel={onClose}
      onConfirm={() => void submit()}
    >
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

      {overLimit ? (
        <p className="ui-text-danger" role="alert">
          Select at most {managedScriptLimits.runNowDevices} Macs per Run now
          request.
        </p>
      ) : null}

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
