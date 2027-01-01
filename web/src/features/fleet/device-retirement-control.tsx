import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import {
  OwnerApiError,
  type DeviceRetirementResult,
  type DeviceSummary,
  type OwnerApiClient,
} from '../../admin-api'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  IdentifierCopy,
  Skeleton,
  Timestamp,
} from '../../components'

type RetirementState =
  'idle' | 'resolving' | 'ready' | 'submitting' | 'failed' | 'succeeded'

export interface DeviceRetirementControlProps {
  readonly devices: readonly DeviceSummary[]
  readonly reviewNotes?: ReactNode
  readonly resolveDevice: OwnerApiClient['getDevice']
  readonly retireDevices: OwnerApiClient['retireDevices']
  readonly onRetired: (result: DeviceRetirementResult) => Promise<void>
}

export function DeviceRetirementControl({
  devices,
  reviewNotes,
  resolveDevice,
  retireDevices,
  onRetired,
}: DeviceRetirementControlProps) {
  const completionRef = useRef<HTMLSpanElement>(null)
  const selectedDevices = exactRetirementDevices(devices)
  const selectedDevicesRef = useRef(selectedDevices)
  useEffect(() => {
    selectedDevicesRef.current = selectedDevices
  }, [selectedDevices])
  const exactSignature = selectedDevices
    .map((device) => device.id)
    .join('\u0000')
  const resolutionGeneration = useRef(0)
  const completed = useRef(false)
  const [exactDevices, setExactDevices] = useState<readonly DeviceSummary[]>([])
  const [confirmationOpen, setConfirmationOpen] = useState(false)
  const [state, setState] = useState<RetirementState>('idle')
  const [idempotencyKey, setIdempotencyKey] = useState<string | null>(null)
  const [message, setMessage] = useState('')

  const resolveExactDevices = useCallback(async () => {
    const currentSelectedDevices = selectedDevicesRef.current
    const generation = ++resolutionGeneration.current
    if (currentSelectedDevices.length === 0 && completed.current) return
    completed.current = false
    setConfirmationOpen(false)
    setIdempotencyKey(null)
    setMessage('')
    setExactDevices([])
    if (currentSelectedDevices.length === 0) {
      setState('idle')
      return
    }
    setState('resolving')
    try {
      const resolved = exactRetirementDevices(
        await Promise.all(
          currentSelectedDevices.map((device) => resolveDevice(device.id)),
        ),
      )
      if (generation !== resolutionGeneration.current) return
      setExactDevices(resolved)
      setState('ready')
    } catch (error) {
      if (generation !== resolutionGeneration.current) return
      setState('failed')
      setMessage(resolutionFailureMessage(error))
    }
  }, [exactSignature, resolveDevice])

  useEffect(() => {
    void resolveExactDevices()
    return () => {
      resolutionGeneration.current++
    }
  }, [resolveExactDevices])

  async function submit() {
    if (
      exactDevices.length === 0 ||
      exactDevices.some((device) => device.authorityStatus !== 'active')
    )
      return
    const operationKey = idempotencyKey ?? crypto.randomUUID()
    setIdempotencyKey(operationKey)
    setState('submitting')
    setMessage('')
    try {
      const result = await retireDevices(
        exactDevices.map((device) => device.id),
        operationKey,
      )
      await onRetired(result)
      completed.current = true
      setState('succeeded')
      setConfirmationOpen(false)
      setIdempotencyKey(null)
      setMessage(
        retiredDevicesMessage(result.receipt.members.length, exactDevices),
      )
      requestAnimationFrame(() => completionRef.current?.focus())
    } catch (error) {
      setState('failed')
      setMessage(retirementFailureMessage(error))
    }
  }

  const busy = state === 'submitting'
  const unavailableReason =
    selectedDevices.length === 0
      ? 'Retire applies to checked agent-enrolled devices with active authority.'
      : state === 'resolving'
        ? 'The exact selection is still being resolved.'
        : exactDevices.some((device) => device.authorityStatus !== 'active')
          ? 'Every checked agent device must have active authority.'
          : exactDevices.length === 0
            ? 'Retry the exact selection before retiring.'
            : undefined
  // A bulk-bar action: the exact list is confirmed inside the existing
  // blast-radius dialog, never in a form beside the table.
  return (
    <div className="fleet-bulk-bar__action">
      <Button
        variant="destructive"
        size="sm"
        onClick={() => setConfirmationOpen(true)}
        disabled={
          busy || state === 'succeeded' || unavailableReason !== undefined
        }
        disabledReason={unavailableReason}
      >
        {busy ? 'Retiring…' : 'Retire'}
      </Button>
      {state === 'resolving' ? (
        <span role="status" aria-live="polite">
          <Skeleton label="Resolving exact retirement selection" />
        </span>
      ) : null}
      {state === 'failed' && exactDevices.length === 0 ? (
        <span>
          <span className="ui-text-danger" role="alert">
            {message}
          </span>{' '}
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void resolveExactDevices()}
          >
            Retry exact selection
          </Button>
        </span>
      ) : null}
      <ConfirmWithBlastRadius
        open={confirmationOpen}
        title="Retire selected devices?"
        actionLabel="Retire exact selection"
        object={{
          kind: exactDevices.length === 1 ? 'Device' : 'Device set',
          name: `${exactDevices.length} exact device ${exactDevices.length === 1 ? 'ID' : 'IDs'}`,
        }}
        blastRadius={`Only the ${exactDevices.length} exact device${exactDevices.length === 1 ? '' : 's'} listed in this dialog.`}
        impact={{
          kind: 'irreversible',
          description:
            'The selected devices lose active management authority and retire from the managed fleet.',
          notUndone:
            'Changes already made on the devices are not reverted, and these device identities are not reactivated.',
        }}
        busy={busy}
        confirmDisabled={
          exactDevices.length === 0 ||
          exactDevices.some((device) => device.authorityStatus !== 'active')
        }
        onCancel={() => setConfirmationOpen(false)}
        onConfirm={() => void submit()}
      >
        <p className="fleet-muted">
          This control does not expand stale state, searches, filters, or pages
          into additional targets.
        </p>
        <ul
          className="fleet-retirement__list"
          aria-label={`Exact ${retirementNoun(exactDevices, 2)} selected for retirement`}
        >
          {exactDevices.map((device) => (
            <li key={device.id} className="fleet-retirement__item">
              <strong>{device.name}</strong>
              <IdentifierCopy
                variant="ghost"
                label="device ID"
                value={device.id}
              />
              <span>
                Authority: <AuthorityBadge status={device.authorityStatus} />
              </span>
              <span>
                Liveness: <LivenessBadge liveness={device.liveness} />
              </span>
              <span>
                Last seen:{' '}
                {device.liveness === 'never-seen' ? (
                  'No authoritative agent activity'
                ) : (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: device.lastSeenAt }}
                  />
                )}
              </span>
            </li>
          ))}
        </ul>
        {reviewNotes}
        {state === 'failed' && exactDevices.length > 0 ? (
          <p className="ui-text-danger" role="alert">
            {message}
          </p>
        ) : null}
      </ConfirmWithBlastRadius>
      {state === 'succeeded' ? (
        <span
          ref={completionRef}
          tabIndex={-1}
          role="status"
          aria-live="polite"
        >
          {message}
        </span>
      ) : null}
    </div>
  )
}

// Linux devices retire through the same control, so a selection that holds one
// is never counted as Macs.
function retirementNoun(
  devices: readonly Pick<DeviceSummary, 'platform'>[],
  count: number,
): string {
  const noun = devices.some((device) => device.platform === 'linux')
    ? 'device'
    : 'Mac'
  return count === 1 ? noun : `${noun}s`
}

export function retiredDevicesMessage(
  count: number,
  devices: readonly Pick<DeviceSummary, 'platform'>[],
): string {
  return `${count} ${retirementNoun(devices, count)} ${count === 1 ? 'was' : 'were'} retired.`
}

export function exactRetirementDevices(
  devices: readonly DeviceSummary[],
): readonly DeviceSummary[] {
  return [
    ...new Map(devices.map((device) => [device.id, device])).values(),
  ].sort((left, right) => left.id.localeCompare(right.id))
}

function AuthorityBadge({
  status,
}: {
  readonly status: DeviceSummary['authorityStatus']
}) {
  return (
    <Badge tone={status === 'active' ? 'success' : 'danger'}>
      {status === 'active' ? 'Active' : 'Revoked'}
    </Badge>
  )
}

function LivenessBadge({
  liveness,
}: {
  readonly liveness: DeviceSummary['liveness']
}) {
  if (liveness === null) return <Badge tone="neutral">Not applicable</Badge>
  if (liveness === 'never-seen') return <Badge tone="neutral">Never seen</Badge>
  return (
    <Badge tone={liveness === 'current' ? 'success' : 'warn'}>
      {liveness === 'current' ? 'Current' : 'Stale'}
    </Badge>
  )
}

function retirementFailureMessage(error: unknown): string {
  if (error instanceof OwnerApiError && error.status === 401)
    return 'The retirement was not completed because this browser session is no longer active. Sign in again, then retry.'
  if (error instanceof OwnerApiError && error.status === 403)
    return 'The retirement was not completed because this session is not allowed to retire devices.'
  if (error instanceof OwnerApiError && error.status === 404)
    return 'The retirement was not completed because at least one exact device is no longer available. Refresh the fleet and select the list again.'
  if (error instanceof OwnerApiError && error.status === 409)
    return 'The retirement was not completed because at least one exact device changed. Refresh the fleet and select the list again.'
  return 'The retirement was not completed. The same exact request can be retried safely.'
}

function resolutionFailureMessage(error: unknown): string {
  if (error instanceof OwnerApiError && error.status === 401)
    return 'The exact device list could not be resolved because this browser session is no longer active. Sign in again, then retry.'
  if (error instanceof OwnerApiError && error.status === 403)
    return 'The exact device list could not be resolved because this session cannot read fleet details.'
  if (error instanceof OwnerApiError && error.status === 404)
    return 'The exact device list could not be resolved because at least one selected device is no longer available. Refresh the fleet and select the list again.'
  return 'The exact device list could not be resolved. Retry before confirming retirement.'
}
