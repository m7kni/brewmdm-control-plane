import { useEffect, useState } from 'react'
import {
  createOwnerApiClient,
  OwnerApiError,
  type DeviceSummary,
  type MDMFleetEnrolmentDetail,
} from '../../admin-api'
import { useCapability } from '../../auth/CapabilityContext'
import { Button, Timestamp } from '../../components'
import { correlatedMDMEnrolmentId } from '../mdm-configuration/load-device-mdm-identity'
import { deviceNameRequest } from '../mdm-enrolments/settings-commands'
import { createDeviceDetailsClient } from './device-details-api'
import { createDeviceMetadataClient } from './device-metadata-api'

interface Props {
  readonly device?: DeviceSummary
  /** Native record detail, not evidence of an endpoint's MDM identity. */
  readonly detail?: MDMFleetEnrolmentDetail | null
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
    sendByDefault: canSend && channel?.supervised === true,
  }
}

export function LogicalNameEditor(props: Props) {
  const { device, detail } = props
  const canManage = useCapability('fleet.metadata.manage')
  const [feedback, setFeedback] = useState({ target: '', message: '' })
  const target = device
    ? `agent:${device.id}`
    : `mdm:${detail?.enrolment.enrolmentId}`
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
      {canManage && (device || (detail && !detail.personallyOwned)) ? (
        <EditName
          key={JSON.stringify([
            device?.id,
            channel?.enrolment.enrolmentId,
            logical,
          ])}
          {...bound}
          setMessage={(message) => setFeedback({ target, message })}
        />
      ) : (
        <p>Logical name: {logical || 'Not set'}</p>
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

function EditName(props: Props & { setMessage: (message: string) => void }) {
  const { device, detail, onSaved, setMessage } = props
  const { logical, canSend, sendByDefault } = logicalNameState(props)
  const [name, setName] = useState(logical ?? '')
  const [send, setSend] = useState(sendByDefault)
  const [busy, setBusy] = useState(false)
  const [proof, setProof] = useState<{
    readonly device: DeviceSummary
    readonly pair: EndpointRenamePair | null
  } | null>(null)
  const [endpointChoice, setEndpointChoice] =
    useState<EndpointRenamePair | null>(null)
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
  async function save() {
    if (busy || (raw && !command)) return
    // Snapshot the checked pair before saving the name. A refresh while the
    // save is in flight must not switch the enrolment or strip the precondition.
    const pair = endpointChoice === endpointPair ? endpointPair : null
    const enrolmentId =
      pair?.enrolmentId ??
      (!device && send && canSend ? detail?.enrolment.enrolmentId : undefined)
    setBusy(true)
    setMessage('')
    let saved = false
    try {
      const change = { logicalName: raw || null }
      if (device) await createDeviceDetailsClient().set(device.id, change)
      else if (detail)
        await createDeviceMetadataClient().setNativeDetails(
          detail.enrolment.enrolmentId,
          change,
        )
      else return
      saved = true
      if (command && enrolmentId !== undefined) {
        await createOwnerApiClient().queueSettingsCommand(
          enrolmentId,
          pair ? { ...command, expectedDeviceId: pair.deviceId } : command,
          crypto.randomUUID(),
        )
        setMessage(
          'Logical name saved. Rename queued, awaiting device inventory.',
        )
      } else if (command && endpointChoice) {
        setMessage(
          'Logical name saved. Rename was not queued. Refresh to check the MDM enrolment.',
        )
      } else setMessage(raw ? 'Logical name saved.' : 'Logical name cleared.')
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
        setEndpointChoice(null)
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
      {endpointPair || canSend ? (
        <label>
          <input
            type="checkbox"
            disabled={busy || !command}
            checked={
              !!command &&
              (endpointPair ? endpointChoice === endpointPair : send)
            }
            onChange={(event) => {
              if (endpointPair)
                setEndpointChoice(event.target.checked ? endpointPair : null)
              else setSend(event.target.checked)
            }}
          />{' '}
          Also rename the device with MDM
        </label>
      ) : null}
      <Button type="submit" disabled={busy || (!!raw && !command)}>
        {raw ? 'Save logical name' : 'Clear logical name'}
      </Button>
    </form>
  )
}
