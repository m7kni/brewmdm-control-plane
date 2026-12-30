import { useEffect, useState } from 'react'
import type { DeviceSummary } from '../../admin-api'
import {
  Button,
  ConfirmWithBlastRadius,
  IdentifierCopy,
  Panel,
  Timestamp,
} from '../../components'
import {
  deviceErasureFailureMessage,
  eraseDeviceData,
  type DeviceErasureReceipt,
  type EraseDeviceFn,
} from './device-erasure-api'

export interface DeviceErasureEligibility {
  readonly authorityStatus: DeviceSummary['authorityStatus']
  readonly deviceDataErasureAuthority: boolean
}

export function canEraseDeviceData({
  authorityStatus,
  deviceDataErasureAuthority,
}: DeviceErasureEligibility): boolean {
  return authorityStatus === 'revoked' && deviceDataErasureAuthority
}

export function deviceErasureUnavailableReason({
  authorityStatus,
  deviceDataErasureAuthority,
}: DeviceErasureEligibility): string | null {
  if (!deviceDataErasureAuthority)
    return 'Only a built-in Owner or Admin can erase retired device data.'
  if (authorityStatus !== 'revoked')
    return 'Revoke or retire this device before erasing its collected data.'
  return null
}

export interface DeviceErasureConfirmationDialogProps {
  readonly open: boolean
  readonly deviceId: string
  readonly deviceName: string
  readonly eligible: boolean
  readonly busy: boolean
  readonly errorMessage: string
  readonly portal?: boolean
  readonly onCancel: () => void
  readonly onConfirm: () => void
}

export function DeviceErasureConfirmationDialog({
  open,
  deviceId,
  deviceName,
  eligible,
  busy,
  errorMessage,
  portal = false,
  onCancel,
  onConfirm,
}: DeviceErasureConfirmationDialogProps) {
  return (
    <ConfirmWithBlastRadius
      open={open && eligible}
      title={`Erase ${deviceName}?`}
      actionLabel={busy ? 'Erasing device data…' : 'Erase device data'}
      object={{ kind: 'Device', name: deviceName }}
      blastRadius={`Only ${deviceName}, device ID ${deviceId}. Unrelated devices are untouched.`}
      impact={{
        kind: 'irreversible',
        description:
          'Permanently deletes this device record and all collected inventory, facts, logs, notes, analytics and command history.',
        notUndone:
          'Erased device data cannot be restored. Existing audit events, the erasure audit event and prior audit exports remain preserved.',
      }}
      typedConfirmation={deviceName}
      busy={busy}
      confirmDisabled={!eligible}
      portal={portal}
      onCancel={onCancel}
      onConfirm={onConfirm}
    >
      <p className="fleet-muted">
        If your session needs a recent confirmation, your identity provider
        prompt will open in place before erasure runs.
      </p>
      {errorMessage !== '' ? (
        <p className="ui-text-danger" role="alert">
          {errorMessage}
        </p>
      ) : null}
    </ConfirmWithBlastRadius>
  )
}

export interface DeviceErasureControlProps {
  readonly deviceId: string
  readonly deviceName: string
  readonly authorityStatus: DeviceSummary['authorityStatus']
  readonly retiredAt: string | null
  readonly deviceDataErasureAuthority: boolean
  readonly eraseDevice?: EraseDeviceFn
  readonly onErased?: (receipt: DeviceErasureReceipt) => void
  readonly portalConfirmation?: boolean
  readonly onConfirmationOpenChange?: (open: boolean) => void
}

export function DeviceErasureControl({
  deviceId,
  deviceName,
  authorityStatus,
  retiredAt,
  deviceDataErasureAuthority,
  eraseDevice = eraseDeviceData,
  onErased,
  portalConfirmation = false,
  onConfirmationOpenChange,
}: DeviceErasureControlProps) {
  const [confirming, setConfirming] = useState(false)
  const [busy, setBusy] = useState(false)
  const [succeeded, setSucceeded] = useState(false)
  const [errorMessage, setErrorMessage] = useState('')

  const eligible = canEraseDeviceData({
    authorityStatus,
    deviceDataErasureAuthority,
  })
  const unavailableReason = deviceErasureUnavailableReason({
    authorityStatus,
    deviceDataErasureAuthority,
  })
  const dialogOpen = confirming && eligible

  useEffect(() => {
    onConfirmationOpenChange?.(dialogOpen)
    return () => onConfirmationOpenChange?.(false)
  }, [dialogOpen, onConfirmationOpenChange])

  async function submit() {
    if (!eligible || busy || succeeded) return
    setBusy(true)
    setErrorMessage('')
    try {
      const receipt = await eraseDevice(deviceId, deviceName)
      setSucceeded(true)
      setConfirming(false)
      onErased?.(receipt)
    } catch (error) {
      setErrorMessage(deviceErasureFailureMessage(error))
    } finally {
      setBusy(false)
    }
  }

  const label =
    retiredAt !== null ? 'Erase retired device data' : 'Erase device data'

  return (
    <div className="fleet-actions">
      <Button
        variant="destructive"
        type="button"
        disabled={!eligible || busy || succeeded}
        onClick={() => {
          if (!eligible) return
          setErrorMessage('')
          setConfirming(true)
        }}
      >
        {busy ? 'Erasing device data…' : label}
      </Button>
      {unavailableReason !== null ? (
        <p className="fleet-muted">{unavailableReason}</p>
      ) : null}
      <DeviceErasureConfirmationDialog
        open={confirming}
        deviceId={deviceId}
        deviceName={deviceName}
        eligible={eligible}
        busy={busy}
        errorMessage={errorMessage}
        portal={portalConfirmation}
        onCancel={() => {
          setConfirming(false)
          setErrorMessage('')
        }}
        onConfirm={() => void submit()}
      />
    </div>
  )
}

export interface DeviceErasedConfirmationProps {
  readonly deviceName: string
  readonly receipt: DeviceErasureReceipt
}

export function DeviceErasedConfirmation({
  deviceName,
  receipt,
}: DeviceErasedConfirmationProps) {
  return (
    <Panel>
      <div role="status" aria-live="polite">
        <h1>Device data erased</h1>
        <p>
          Collected data for <strong>{deviceName}</strong> was permanently
          erased on{' '}
          <Timestamp value={{ kind: 'rfc3339', value: receipt.erasedAt }} />.
          Audit history for this device and its erasure remains preserved.
        </p>
        <p>
          <IdentifierCopy
            variant="ghost"
            label="device ID"
            value={receipt.deviceId}
          />
        </p>
        <div className="fleet-actions">
          <Button variant="primary" href="/devices?retired=true">
            Back to retired devices
          </Button>
          <Button variant="secondary" href="/devices">
            Back to devices
          </Button>
        </div>
      </div>
    </Panel>
  )
}
