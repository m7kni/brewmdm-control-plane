import { useEffect, useState } from 'react'
import {
  createOwnerApiClient,
  OwnerApiError,
  type DeviceSummary,
  type MDMFleetEnrolmentDetail,
} from '../../admin-api'
import { useCapability } from '../../auth/CapabilityContext'
import { Button, ConfirmWithBlastRadius, Timestamp } from '../../components'
import { correlatedMDMEnrolmentId } from '../mdm-configuration/load-device-mdm-identity'
import { deviceNameRequest } from '../mdm-enrolments/settings-commands'
import { createDeviceDetailsClient } from './device-details-api'
import { createDeviceMetadataClient } from './device-metadata-api'

interface Props {
  readonly device?: DeviceSummary
  /** Native record detail, not evidence of an endpoint's MDM identity. */
  readonly detail?: MDMFleetEnrolmentDetail | null
  readonly pairedFetch?: typeof fetch
  readonly onSaved: () => void
}

export function logicalNameState({
  device,
  detail,
}: Pick<Props, 'device' | 'detail'>) {
  const channel = device ? undefined : detail?.enrolment
  const target = device ?? channel
  const reported = channel?.deviceName ?? device?.deviceName ?? device?.name
  const logical =
    target?.logicalName === undefined
      ? channel
        ? (detail?.intendedDeviceName ?? reported)
        : reported
      : target.logicalName
  const canSend =
    channel?.state === 'active' &&
    detail?.settingsCommands?.actions.some(
      (action) => action.action === 'device-name' && action.available,
    ) === true
  return {
    reported,
    logical,
    canSend,
  }
}

export function LogicalNameEditor(props: Props) {
  const { device, detail } = props
  const canManage = useCapability('fleet.metadata.manage')
  const [feedback, setFeedback] = useState({ target: '', message: '' })
  const [editingTarget, setEditingTarget] = useState<string | null>(null)
  const target = device
    ? `agent:${device.id}`
    : `mdm:${detail?.enrolment.enrolmentId}`
  const editing = editingTarget === target
  const canEdit =
    canManage &&
    (device !== undefined || (detail != null && !detail.personallyOwned))
  const channel = device ? null : (detail ?? null)
  const bound = { ...props, detail: channel }
  const { reported, logical } = logicalNameState(bound)
  const observation = channel?.inventory.items.find(
    (item) =>
      item.name === 'DeviceName' &&
      item.state === 'reported' &&
      item.value === reported,
  )
  return (
    <section aria-label="Logical name">
      <p>
        Reported name: {reported || 'Not reported'}{' '}
        {observation ? (
          <Timestamp
            value={{ kind: 'rfc3339', value: observation.observedAt }}
          />
        ) : null}
      </p>
      {logical && reported && logical !== reported ? (
        <p>The reported name differs from the logical name.</p>
      ) : null}
      {canEdit && editing ? (
        <EditName
          key={JSON.stringify([
            device?.id,
            channel?.enrolment.enrolmentId,
            logical,
          ])}
          {...bound}
          onCancel={() => setEditingTarget(null)}
          setMessage={(message) => setFeedback({ target, message })}
        />
      ) : (
        <>
          <p>Logical name: {logical || 'Not set'}</p>
          {canEdit ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setEditingTarget(target)}
            >
              Edit name
            </Button>
          ) : null}
        </>
      )}
      {feedback.target === target && feedback.message ? (
        <p role="status">{feedback.message}</p>
      ) : null}
    </section>
  )
}

interface EndpointRenamePair {
  readonly deviceId: string
  readonly enrolmentId: string
}

async function readEndpointRenamePair(
  device: DeviceSummary,
): Promise<EndpointRenamePair | null> {
  const link = device.mdmEnrolment
  if (
    device.platform !== 'macos' ||
    device.authorityStatus !== 'active' ||
    link?.status !== 'enrolled' ||
    link.enrolmentId === undefined
  )
    return null

  const api = createOwnerApiClient()
  // Check the latest confirmed link against the list before offering a change.
  const { mdm } = await api.getDeviceMDM(device.id)
  const enrolmentId = correlatedMDMEnrolmentId(mdm)
  if (
    mdm.correlation?.status !== 'verified' ||
    enrolmentId !== link.enrolmentId
  )
    return null

  const detail = await api.getMDMEnrolment(enrolmentId)
  const { enrolment } = detail
  return !detail.personallyOwned &&
    enrolment.correlation === 'verified' &&
    enrolment.platform === 'macos' &&
    enrolment.modelFamily === 'Mac' &&
    enrolment.enrolmentType === 'device' &&
    logicalNameState({ detail }).canSend
    ? { deviceId: device.id, enrolmentId }
    : null
}

function EditName(
  props: Props & {
    onCancel: () => void
    setMessage: (message: string) => void
  },
) {
  const { device, detail, onSaved, onCancel, setMessage, pairedFetch } = props
  const { logical, canSend, reported } = logicalNameState(props)
  const [name, setName] = useState(logical ?? '')
  const [busy, setBusy] = useState(false)
  const [proof, setProof] = useState<{
    readonly device: DeviceSummary
    readonly pair: EndpointRenamePair | null
  } | null>(null)
  const [review, setReview] = useState<{
    readonly name: string
    readonly enrolmentId: string
    readonly pair: EndpointRenamePair | null
  } | null>(null)
  const endpointPair =
    proof !== null && proof.device === device ? proof.pair : null
  useEffect(() => {
    if (!device) return
    let active = true
    void readEndpointRenamePair(device)
      .catch(() => null)
      .then((pair) => {
        if (active) setProof({ device, pair })
      })
    return () => {
      active = false
    }
  }, [device])
  const raw = name.trim()
  const command = deviceNameRequest(raw)
  const renameEnrolmentId =
    endpointPair?.enrolmentId ??
    (!device && canSend ? detail?.enrolment.enrolmentId : undefined)
  const currentReview =
    review !== null &&
    review.enrolmentId === renameEnrolmentId &&
    review.pair === endpointPair
  async function save(rename: typeof review = null) {
    if (busy || (raw && !command)) return
    if (rename !== null && !currentReview) return
    // Bind both writes to the approved name and verified enrolment, even when
    // a later read arrives while the console edit is being saved.
    const nameToSave = rename?.name ?? raw
    const renameCommand =
      rename === null ? null : deviceNameRequest(rename.name)
    const pair = rename?.pair
    const enrolmentId = rename?.enrolmentId
    setBusy(true)
    setMessage('')
    let saved = false
    try {
      const change = { logicalName: nameToSave || null }
      if (device) await createDeviceDetailsClient().set(device.id, change)
      else if (detail)
        await createDeviceMetadataClient({
          fetch: pairedFetch,
        }).setNativeDetails(detail.enrolment.enrolmentId, change)
      else return
      saved = true
      if (renameCommand && enrolmentId !== undefined) {
        await createOwnerApiClient({ fetch: pairedFetch }).queueSettingsCommand(
          enrolmentId,
          pair
            ? { ...renameCommand, expectedDeviceId: pair.deviceId }
            : renameCommand,
          crypto.randomUUID(),
        )
        setMessage(
          'Logical name saved. Rename queued, awaiting device inventory.',
        )
      } else
        setMessage(nameToSave ? 'Logical name saved.' : 'Logical name cleared.')
    } catch (error) {
      if (
        saved &&
        pair &&
        error instanceof OwnerApiError &&
        error.status === 409
      ) {
        setProof(null)
        setMessage(
          'Logical name saved. Rename was not queued. Refresh to check the MDM enrolment.',
        )
      } else {
        setMessage(
          saved
            ? 'Logical name saved. Rename not confirmed. Check command history before trying again.'
            : 'Could not save the logical name. No rename was sent.',
        )
      }
    } finally {
      setBusy(false)
      if (saved) {
        setReview(null)
        onSaved()
      }
    }
  }
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        void save()
      }}
    >
      <label>
        Logical name{' '}
        <input
          disabled={busy}
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
      </label>
      {raw && !command ? (
        <p role="alert">Enter a shorter name without control characters.</p>
      ) : null}
      <Button type="submit" disabled={busy || (!!raw && !command)}>
        {raw ? 'Save logical name' : 'Clear logical name'}
      </Button>
      {renameEnrolmentId === undefined ? null : (
        <Button
          type="button"
          variant="secondary"
          disabled={busy || !command}
          onClick={() =>
            setReview({
              name: raw,
              enrolmentId: renameEnrolmentId,
              pair: endpointPair,
            })
          }
        >
          Review device rename
        </Button>
      )}
      <Button type="button" variant="ghost" disabled={busy} onClick={onCancel}>
        Cancel edit
      </Button>
      <p>
        Saving the logical name updates the console. A device rename also queues
        an MDM command.
      </p>
      {review === null ? null : (
        <ConfirmWithBlastRadius
          open
          title="Rename the device?"
          actionLabel="Save and queue rename"
          object={{ kind: 'Device', name: reported || review.enrolmentId }}
          blastRadius={`Saves ${review.name} in the console and queues an MDM rename for enrolment ${review.enrolmentId}.`}
          impact={{
            kind: 'fleet-change',
            description:
              'The new device name takes effect when the device receives the command. Inventory confirms the reported name.',
          }}
          busy={busy}
          confirmDisabled={!currentReview}
          onCancel={() => setReview(null)}
          onConfirm={() => void save(review)}
        >
          {currentReview ? null : (
            <p role="status">
              The verified enrolment changed. Review the current device record.
            </p>
          )}
        </ConfirmWithBlastRadius>
      )}
    </form>
  )
}
