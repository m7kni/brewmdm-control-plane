import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import {
  OwnerApiError,
  type MDMDeviceRead,
  type MDMFleetEnrolmentEligibility,
  type OwnerApiClient,
} from '../../admin-api'
import { Button } from '../../components'
import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleHref } from '../../lib/console-links'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { correlatedMDMEnrolmentId } from '../mdm-configuration/load-device-mdm-identity'
import { DestructiveCommandDialog } from '../mdm-enrolments/destructive-commands'
import { EnrolmentLifecycleActions } from '../mdm-enrolments/EnrolmentLifecycleActions'
import { LostModeActions } from '../mdm-enrolments/lost-mode'
import { MDMCommandReceiptLink } from '../mdm-enrolments/MDMCommandHistory'

interface LinkedEnrolmentProps {
  readonly deviceId: string
  readonly deviceName: string
  readonly api: OwnerApiClient
  readonly allowDestructive: boolean
  readonly allowRetirement: boolean
  readonly allowLostMode: boolean
  readonly onFollow: () => void
  readonly onConfirmationOpenChange: (open: boolean) => void
}

export function LinkedEnrolmentActions({
  mdm,
  pending,
  failed,
  canBrowse,
  onRetry,
  ...props
}: LinkedEnrolmentProps & {
  readonly mdm: MDMDeviceRead['mdm'] | null
  readonly pending: boolean
  readonly failed: boolean
  readonly canBrowse: boolean
  readonly onRetry: () => void
}) {
  if (pending) return <p>Checking the MDM enrolment…</p>
  if (failed)
    return (
      <p>
        Could not check the MDM enrolment.{' '}
        <Button variant="secondary" onClick={onRetry}>
          Try again
        </Button>
      </p>
    )
  const verifiedId = mdm === null ? null : correlatedMDMEnrolmentId(mdm)
  if (verifiedId !== null)
    return (
      <VerifiedEnrolment key={verifiedId} enrolmentId={verifiedId} {...props} />
    )
  const ids = [
    ...new Set(
      mdm?.declarative.channels
        .filter(({ channel }) => channel === 'device')
        .map(({ enrolmentId }) => enrolmentId),
    ),
  ]
  return (
    <section aria-label="MDM enrolments">
      <p>
        {ids.length > 1
          ? 'More than one MDM enrolment is linked. Open the exact record to review its actions.'
          : 'No verified MDM enrolment is linked to this device.'}
      </p>
      {ids.map((id) => (
        <Button
          key={id}
          variant="secondary"
          href={deviceRecordHref('enrolment', id)}
          onClick={props.onFollow}
        >
          MDM enrolment {id}
        </Button>
      ))}
      {ids.length === 0 && canBrowse ? (
        <Button
          variant="secondary"
          href={consoleHref('mdm-enrolments')}
          onClick={props.onFollow}
        >
          View MDM enrolments
        </Button>
      ) : null}
    </section>
  )
}

function focusReceipt(node: HTMLParagraphElement | null) {
  node?.focus()
}

function VerifiedEnrolment({
  deviceId,
  deviceName,
  enrolmentId,
  api,
  allowDestructive,
  allowRetirement,
  allowLostMode,
  onFollow,
  onConfirmationOpenChange,
}: LinkedEnrolmentProps & { readonly enrolmentId: string }) {
  const { sessionIdentity } = useCapabilities()
  const activeSession = useRef<object | null>(null)
  const [detail, setDetail] = useState<MDMFleetEnrolmentEligibility | null>(
    null,
  )
  const [failed, setFailed] = useState(false)
  const [attempt, setAttempt] = useState(0)
  const [action, setAction] = useState<'lock' | 'erase' | null>(null)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<ReactNode>(null)
  const [lifecycleNotice, setLifecycleNotice] = useState<ReactNode>(null)
  const [openingLostMode, setOpeningLostMode] = useState(false)
  const [openingRetirement, setOpeningRetirement] = useState(false)
  const confirming = action !== null || openingLostMode || openingRetirement
  useLayoutEffect(() => {
    activeSession.current = sessionIdentity
    return () => {
      activeSession.current = null
    }
  }, [sessionIdentity])
  useLayoutEffect(() => {
    onConfirmationOpenChange(confirming)
    return () => onConfirmationOpenChange(false)
  }, [confirming, onConfirmationOpenChange])
  useEffect(() => {
    let current = true
    void api.getMDMEnrolment(enrolmentId, { view: 'eligibility' }).then(
      (value) => {
        if (!current) return
        if (
          value.enrolment.enrolmentId !== enrolmentId ||
          value.verifiedAgentDeviceId !== deviceId
        ) {
          setFailed(true)
          return
        }
        setDetail(value)
        setFailed(false)
      },
      () => {
        if (current) setFailed(true)
      },
    )
    return () => {
      current = false
    }
  }, [api, attempt, deviceId, enrolmentId, sessionIdentity])

  // Only the identical request from this visit can recover a receipt after
  // retirement. Every new attempt still needs both active directions.
  const uncertainRetirement = useRef<{
    session: object
    key: string
    target: string
  } | null>(null)
  async function verifyLink(target: string, recoveringRetirement = false) {
    // An enrolment can change while a confirmation is open. Re-read the
    // binding and refuse the request before the command producer in that case.
    if (activeSession.current !== sessionIdentity || target !== enrolmentId)
      throw new OwnerApiError(409)
    const [read, eligibility] = await Promise.all([
      api.getDeviceMDM(deviceId).catch(() => null),
      api
        .getMDMEnrolment(enrolmentId, { view: 'eligibility' })
        .catch(() => null),
    ])
    if (
      recoveringRetirement &&
      activeSession.current === sessionIdentity &&
      eligibility?.enrolment.enrolmentId === target &&
      eligibility.enrolment.state === 'retired'
    )
      return
    if (
      activeSession.current !== sessionIdentity ||
      eligibility?.enrolment.enrolmentId !== target ||
      eligibility.verifiedAgentDeviceId !== deviceId ||
      read?.deviceId !== deviceId ||
      correlatedMDMEnrolmentId(read.mdm) !== enrolmentId
    )
      throw new OwnerApiError(409)
  }
  const guarded: OwnerApiClient = {
    ...api,
    async queueDestructiveCommand(...args) {
      await verifyLink(args[0])
      return api.queueDestructiveCommand(...args)
    },
    async retireMDMEnrolment(target, key) {
      const previous = uncertainRetirement.current
      const replay =
        previous?.session === sessionIdentity &&
        previous.target === target &&
        previous.key === key
      if (!replay) uncertainRetirement.current = null
      await verifyLink(target, replay)
      try {
        const receipt = await api.retireMDMEnrolment(target, key)
        uncertainRetirement.current = null
        return receipt
      } catch (error) {
        if (
          !(error instanceof OwnerApiError) ||
          ![400, 401, 403, 409].includes(error.status ?? 0)
        )
          uncertainRetirement.current = {
            session: sessionIdentity,
            key,
            target,
          }
        throw error
      }
    },
    async queueLostModeCommand(...args) {
      await verifyLink(args[0])
      return api.queueLostModeCommand(...args)
    },
  }
  // A retirement receipt ends this enrolment visit. The retired channel
  // can no longer attest the pairing, so do not read it as a failed proof.
  if (lifecycleNotice !== null)
    return (
      <p role="status" tabIndex={-1} ref={focusReceipt}>
        {lifecycleNotice}
      </p>
    )
  const actions =
    allowDestructive && detail !== null
      ? detail.actions.filter(
          ({ action }) => action === 'lock' || action === 'erase',
        )
      : []
  const selected = actions.find(
    (item) => item.action === action && item.available,
  )
  const targetActive = detail?.enrolment.state === 'active' && !failed
  if (action !== null && (!targetActive || !selected)) setAction(null)
  return (
    <section aria-label="Verified MDM enrolment">
      <Button
        variant="secondary"
        href={deviceRecordHref('enrolment', enrolmentId)}
        onClick={onFollow}
      >
        View MDM enrolment
      </Button>
      {failed ? (
        <p>
          MDM eligibility could not be checked.{' '}
          <Button
            variant="secondary"
            onClick={() => {
              setFailed(false)
              setDetail(null)
              setAttempt((value) => value + 1)
            }}
          >
            Try again
          </Button>
        </p>
      ) : null}
      {detail === null && !failed ? <p>Checking MDM eligibility…</p> : null}
      {targetActive &&
      allowLostMode &&
      detail?.lostMode !== null &&
      detail?.lostMode !== undefined ? (
        <LostModeActions
          enrolmentId={enrolmentId}
          deviceName={deviceName}
          lostMode={detail.lostMode}
          api={guarded}
          busy={busy}
          setBusy={setBusy}
          portal
          onConfirmationOpenChange={setOpeningLostMode}
        />
      ) : null}
      <div className="fleet-actions">
        {actions.map((item) => (
          <Button
            key={item.action}
            variant="destructive"
            disabled={!item.available || !targetActive || busy}
            disabledReason={item.reason ?? undefined}
            onClick={() => {
              setNotice(null)
              setAction(item.action === 'lock' ? 'lock' : 'erase')
            }}
          >
            {item.action === 'lock' ? 'Lock' : 'Erase'}
          </Button>
        ))}
      </div>
      {detail !== null && !failed && allowRetirement ? (
        <EnrolmentLifecycleActions
          enrolmentId={enrolmentId}
          deviceName={deviceName}
          state={detail.enrolment.state}
          api={guarded}
          busy={busy}
          setBusy={setBusy}
          notice={null}
          onCompleted={(_, message) => setLifecycleNotice(message)}
          onRefused={() => {
            if (uncertainRetirement.current === null)
              setAttempt((value) => value + 1)
          }}
          retirementOnly
          portal
          onConfirmationOpenChange={setOpeningRetirement}
        />
      ) : null}
      {detail !== null && action !== null ? (
        <DestructiveCommandDialog
          key={`${action}:${detail.enrolment.serialNumber ?? ''}`}
          action={targetActive && selected ? action : null}
          enrolmentId={enrolmentId}
          deviceName={deviceName}
          platform={detail.enrolment.platform}
          serialNumber={detail.enrolment.serialNumber}
          copySerial
          portal
          api={guarded}
          busy={busy}
          setBusy={setBusy}
          onClose={() => setAction(null)}
          onNotice={(message, commandUuid) =>
            setNotice(
              <>
                {message}{' '}
                {commandUuid === undefined ? null : (
                  <MDMCommandReceiptLink
                    enrolmentId={enrolmentId}
                    commandUuid={commandUuid}
                  />
                )}
              </>,
            )
          }
        />
      ) : null}
      {notice === null ? null : <p role="status">{notice}</p>}
    </section>
  )
}
