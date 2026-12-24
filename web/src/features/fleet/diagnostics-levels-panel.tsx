import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import {
  OwnerApiError,
  type DiagnosticsConfiguration,
  type DiagnosticsLevel,
  type DiagnosticsLevels,
  type OwnerApiClient,
} from '../../admin-api'
import {
  Button,
  ConfirmWithBlastRadius,
  ErrorState,
  Field,
  Panel,
  Skeleton,
  Timestamp,
} from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'

const diagnosticLevels: readonly {
  readonly value: DiagnosticsLevel
  readonly label: string
}[] = [
  { value: 'error', label: 'Error' },
  { value: 'info', label: 'Info' },
  { value: 'debug', label: 'Debug' },
]

export function diagnosticsRemainingDuration(
  expiresAt: number,
  now = Date.now(),
): string {
  const remaining = Math.max(0, expiresAt * 1000 - now)
  const seconds = Math.ceil(remaining / 1000)
  const hours = Math.floor(seconds / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  const remainder = seconds % 60
  if (hours > 0) return `${hours}h ${minutes}m remaining`
  if (minutes > 0) return `${minutes}m ${remainder}s remaining`
  return `${remainder}s remaining`
}

export function DiagnosticsLevelsPanel({
  deviceId,
  api,
  mayManage,
}: {
  readonly deviceId: string
  readonly api: Pick<
    OwnerApiClient,
    | 'getFleetDiagnosticsLevels'
    | 'getDeviceDiagnosticsLevels'
    | 'setFleetDiagnosticsLevels'
    | 'setDeviceDiagnosticsLevels'
    | 'clearFleetDiagnosticsLevels'
    | 'clearDeviceDiagnosticsLevels'
  >
  readonly mayManage: boolean
}) {
  const [effective, setEffective] = useState<DiagnosticsConfiguration | null>(
    null,
  )
  const [fleet, setFleet] = useState<DiagnosticsConfiguration | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [loadFailure, setLoadFailure] = useState<ConsoleAPIError | undefined>()
  const [now, setNow] = useState(() => Date.now())
  const [scope, setScope] = useState<'device' | 'fleet'>('device')
  const [levels, setLevels] = useState<DiagnosticsLevels>({
    daemon: 'info',
    containment: 'info',
    rootHelper: 'info',
  })
  const [expiresInSeconds, setExpiresInSeconds] = useState('3600')
  const [pendingClear, setPendingClear] = useState<'device' | 'fleet' | null>(
    null,
  )

  const load = useCallback(async () => {
    setLoading(true)
    setMessage('')
    setLoadFailure(undefined)
    try {
      const [device, fleetConfiguration] = await Promise.all([
        api.getDeviceDiagnosticsLevels(deviceId),
        api.getFleetDiagnosticsLevels(),
      ])
      setEffective(device)
      setFleet(fleetConfiguration)
      setLevels(device.levels)
    } catch (error) {
      const failure = diagnosticsLoadFailure(error)
      setLoadFailure(failure)
      setMessage(
        failure?.cause.kind === 'http-status' && failure.cause.status === 403
          ? 'Reading diagnostics levels requires the endpoint.update.read capability.'
          : 'The rest of this device view is unchanged.',
      )
    } finally {
      setLoading(false)
    }
  }, [api, deviceId])

  useEffect(() => {
    void load()
  }, [load])
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [])

  async function raise(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const duration = Number(expiresInSeconds)
    if (!Number.isInteger(duration) || duration < 1) {
      setMessage('Choose a supported expiry duration.')
      return
    }
    setBusy(true)
    setMessage('')
    try {
      const request = { levels, expiresInSeconds: duration }
      if (scope === 'device')
        await api.setDeviceDiagnosticsLevels(deviceId, request)
      else await api.setFleetDiagnosticsLevels(request)
      await load()
      setMessage(
        `${scope === 'device' ? 'Device' : 'Fleet'} diagnostics levels raised.`,
      )
    } catch {
      setMessage(
        'Diagnostics levels could not be raised. Refresh before trying again.',
      )
    } finally {
      setBusy(false)
    }
  }

  async function clear(scopeToClear: 'device' | 'fleet') {
    setBusy(true)
    setMessage('')
    try {
      if (scopeToClear === 'device')
        await api.clearDeviceDiagnosticsLevels(deviceId)
      else await api.clearFleetDiagnosticsLevels()
      await load()
      setMessage(
        `${scopeToClear === 'device' ? 'Device' : 'Fleet'} diagnostics override cleared.`,
      )
    } catch {
      setMessage(
        `${scopeToClear === 'device' ? 'Device' : 'Fleet'} diagnostics override could not be cleared. Refresh before trying again.`,
      )
    } finally {
      setBusy(false)
    }
  }

  if (loading && effective === null)
    return (
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Diagnostics</p>
            <h2 className="ui-panel__title">Effective log levels</h2>
          </div>
        </header>
        <Skeleton label="Loading diagnostics levels" />
      </Panel>
    )
  if (effective === null)
    return (
      <ErrorState
        title="Diagnostics levels could not be loaded"
        message={message}
        failure={loadFailure}
        action={
          <Button variant="outline" size="sm" onClick={() => void load()}>
            Try again
          </Button>
        }
      />
    )

  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Diagnostics</p>
          <h2 className="ui-panel__title">Effective log levels</h2>
        </div>
        <Button
          variant="secondary"
          size="sm"
          disabled={loading || busy}
          onClick={() => void load()}
        >
          Refresh diagnostics
        </Button>
      </header>
      <dl className="fleet-summary" aria-label="Effective diagnostics levels">
        <DiagnosticItem
          label="Daemon"
          value={levelLabel(effective.levels.daemon)}
        />
        <DiagnosticItem
          label="Containment"
          value={levelLabel(effective.levels.containment)}
        />
        <DiagnosticItem
          label="Root helper"
          value={levelLabel(effective.levels.rootHelper)}
        />
        <DiagnosticItem label="Source" value={sourceLabel(effective.source)} />
        <div className="fleet-summary__item">
          <dt className="fleet-summary__label">Expires</dt>
          <dd className="fleet-summary__value">
            <Timestamp
              value={{ kind: 'unix-seconds', value: effective.expiresAt }}
            />{' '}
            <span className="fleet-muted">
              ({diagnosticsRemainingDuration(effective.expiresAt, now)})
            </span>
          </dd>
        </div>
      </dl>
      {fleet !== null ? (
        <p className="fleet-muted">
          Fleet diagnostics setting resolves until{' '}
          <Timestamp value={{ kind: 'unix-seconds', value: fleet.expiresAt }} />
          .
        </p>
      ) : null}
      {mayManage ? (
        <form
          className="fleet-diagnostics__form"
          onSubmit={(event) => void raise(event)}
        >
          <Field id="diagnostics-scope" label="Apply override to">
            <NativeSelect
              id="diagnostics-scope"
              value={scope}
              disabled={busy}
              onChange={(event) =>
                setScope(event.target.value as 'device' | 'fleet')
              }
            >
              <NativeSelectOption value="device">
                This device
              </NativeSelectOption>
              <NativeSelectOption value="fleet">Fleet</NativeSelectOption>
            </NativeSelect>
          </Field>
          <DiagnosticLevelSelect
            id="diagnostics-daemon"
            label="Daemon level"
            value={levels.daemon}
            disabled={busy}
            onChange={(value) =>
              setLevels((current) => ({ ...current, daemon: value }))
            }
          />
          <DiagnosticLevelSelect
            id="diagnostics-containment"
            label="Containment level"
            value={levels.containment}
            disabled={busy}
            onChange={(value) =>
              setLevels((current) => ({ ...current, containment: value }))
            }
          />
          <DiagnosticLevelSelect
            id="diagnostics-root-helper"
            label="Root helper level"
            value={levels.rootHelper}
            disabled={busy}
            onChange={(value) =>
              setLevels((current) => ({ ...current, rootHelper: value }))
            }
          />
          <Field id="diagnostics-expiry" label="Expiry">
            <NativeSelect
              id="diagnostics-expiry"
              disabled={busy}
              value={expiresInSeconds}
              onChange={(event) => setExpiresInSeconds(event.target.value)}
            >
              <NativeSelectOption value="3600">1 hour</NativeSelectOption>
              <NativeSelectOption value="14400">4 hours</NativeSelectOption>
              <NativeSelectOption value="43200">12 hours</NativeSelectOption>
              <NativeSelectOption value="86400">1 day</NativeSelectOption>
            </NativeSelect>
          </Field>
          <Button variant="primary" type="submit" disabled={busy}>
            Raise diagnostics level
          </Button>
        </form>
      ) : null}
      {mayManage ? (
        <div className="fleet-actions" aria-label="Clear diagnostics overrides">
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => setPendingClear('device')}
          >
            Clear device override
          </Button>
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => setPendingClear('fleet')}
          >
            Clear fleet override
          </Button>
        </div>
      ) : null}
      <ConfirmWithBlastRadius
        open={pendingClear !== null}
        title={`Clear ${pendingClear ?? 'diagnostics'} override?`}
        actionLabel="Clear override"
        object={{
          kind: pendingClear === 'fleet' ? 'Fleet override' : 'Device override',
          name:
            pendingClear === 'fleet'
              ? 'Fleet diagnostics levels'
              : 'This device’s diagnostics levels',
        }}
        blastRadius={
          pendingClear === 'fleet'
            ? 'Every device currently inheriting the fleet override.'
            : 'This device only.'
        }
        impact={{
          kind: 'fleet-change',
          description:
            'Affected devices immediately fall back to their next configured diagnostics source.',
        }}
        busy={busy}
        onCancel={() => setPendingClear(null)}
        onConfirm={() => {
          if (pendingClear === null) return
          const scopeToClear = pendingClear
          setPendingClear(null)
          void clear(scopeToClear)
        }}
      />
      {message ? (
        <p
          role={message.includes('could not') ? 'alert' : 'status'}
          aria-live="polite"
          className="fleet-muted"
        >
          {message}
        </p>
      ) : null}
    </Panel>
  )
}

function diagnosticsLoadFailure(error: unknown): ConsoleAPIError | undefined {
  if (error instanceof OwnerApiError) return error.failure ?? undefined
  return error instanceof ConsoleAPIError ? error : undefined
}

function DiagnosticLevelSelect({
  id,
  label,
  value,
  disabled,
  onChange,
}: {
  readonly id: string
  readonly label: string
  readonly value: DiagnosticsLevel
  readonly disabled: boolean
  readonly onChange: (value: DiagnosticsLevel) => void
}) {
  return (
    <Field id={id} label={label}>
      <NativeSelect
        id={id}
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value as DiagnosticsLevel)}
      >
        {diagnosticLevels.map((level) => (
          <NativeSelectOption key={level.value} value={level.value}>
            {level.label}
          </NativeSelectOption>
        ))}
      </NativeSelect>
    </Field>
  )
}

function DiagnosticItem({
  label,
  value,
}: {
  readonly label: string
  readonly value: string
}) {
  return (
    <div className="fleet-summary__item">
      <dt className="fleet-summary__label">{label}</dt>
      <dd className="fleet-summary__value">{value}</dd>
    </div>
  )
}
function levelLabel(level: DiagnosticsLevel): string {
  return (
    diagnosticLevels.find((candidate) => candidate.value === level)?.label ??
    level
  )
}
function sourceLabel(source: DiagnosticsConfiguration['source']): string {
  return source === 'device'
    ? 'Device override'
    : source === 'fleet'
      ? 'Fleet override'
      : 'Default'
}
