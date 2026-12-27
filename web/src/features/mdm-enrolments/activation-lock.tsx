import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { Link } from 'react-router'
import {
  OwnerApiError,
  mdmActivationLockServerUnavailableReasons,
  mdmSecretRevealReasonCodes,
  type MDMActivationLockCustody,
  type MDMActivationLockServerUnavailable,
  type MDMActivationLockReveal,
  type MDMActivationLockStatus,
  type MDMSecretRevealReasonCode,
  type OwnerApiClient,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Dialog, Panel, Timestamp } from '../../components'
import { appleBusinessSetupHref } from '../settings-directory/settings-directory'
import { MDMCommandReceiptLink } from './MDMCommandHistory'

// The server decides reveals on the current session's shared step-up window.
// If it returns step-up-required, the shared prompt confirms in place before
// retrying the same reason-only request.

type ActivationLockApi = Pick<
  OwnerApiClient,
  | 'getMDMActivationLock'
  | 'revealActivationLockBypassCodeInWindow'
  | 'setActivationLockPolicy'
  | 'enableServerActivationLock'
>

// The wording follows the server's own contract for each custody state
// (GET .../activation-lock in the OpenAPI document).
const custodyText: Record<MDMActivationLockCustody, string> = {
  'not-watched':
    'Not watched. Retrieval starts once the server sees this device supervised.',
  pending:
    'Pending. The server is fetching the bypass code the device creates.',
  escrowed: 'Escrowed. A bypass code from this enrolment is stored encrypted.',
  missed:
    'Missed. The retrieval window ended before the device returned a bypass code.',
  'missed-baseline':
    'Missed before monitoring. The device was first seen after its retrieval window had already ended.',
  exhausted:
    'Stopped. The Mac did not answer its last allowed request for a bypass code. A new enrolment restarts retrieval.',
}

const macLockText: Record<
  NonNullable<MDMActivationLockStatus['macObservation']>['state'],
  string
> = {
  locked: 'Activation Lock is on',
  unlocked: 'Activation Lock is off',
  unknown: 'Unknown. No usable Activation Lock observation is available.',
  unsupported: 'Status is not supported for this unsupervised Mac.',
  'not-applicable': 'Status does not apply to this enrolment.',
}

export const reasonLabels: Record<MDMSecretRevealReasonCode, string> = {
  user_locked_out: 'A user is locked out of the device',
  device_recovery: 'Recovering the device',
  security_investigation: 'Security investigation',
  other: 'Other',
}

// After a reveal POST, an unknown outcome must not deny a possible
// server-side reveal and audit event.
const revealRefusals = {
  forbidden:
    'The server refused this reveal. Only Owners and Admins with a current session can reveal Activation Lock bypass codes. Nothing was revealed.',
  noCurrentCode:
    'No bypass code is escrowed for this device, or a newer one replaced it during the reveal. Nothing was revealed. Refresh the Activation Lock state and start again.',
  stepUp:
    'This reveal needs a recent confirmation of your sign-in. Choose Reveal again and confirm when asked. Nothing was revealed.',
  unknown:
    'The reveal outcome is unknown. The code was not shown. The server may have recorded the reveal in the audit log.',
} as const

// One closed reason per way organisation-linked Activation Lock can be out of
// reach. The status read and a refused enable request carry the same value.
const serverUnavailableText: Record<
  MDMActivationLockServerUnavailable,
  string
> = {
  'apple-business-not-connected':
    'Apple Business is not connected, so this device cannot be linked to your organisation.',
  'device-not-eligible':
    'Only a supervised iPhone or iPad enrolled through Automated Device Enrolment can be linked to your organisation.',
  'device-not-linked':
    'This device is not yet linked in Apple Business. It becomes available after a sync lists it under the connected service.',
  'enrolment-inactive':
    'This enrolment is not active. Organisation-linked Activation Lock needs an active device enrolment.',
}

function serverUnavailableReason(
  value: unknown,
): MDMActivationLockServerUnavailable | null {
  return (
    mdmActivationLockServerUnavailableReasons.find(
      (reason) => reason === value,
    ) ?? null
  )
}

// The cause of a refused enable request: a 409 whose cause is one closed reason.
function refusedReason(
  error: unknown,
): MDMActivationLockServerUnavailable | null {
  if (
    !(error instanceof OwnerApiError) ||
    error.status !== 409 ||
    error.failure?.cause.kind !== 'http-status'
  )
    return null
  return serverUnavailableReason(error.failure.cause.detail)
}

export function ServerUnavailableNotice({
  reason,
  alert = false,
}: {
  readonly reason: MDMActivationLockServerUnavailable
  readonly alert?: boolean
}) {
  const { hasFleetCapability } = useCapabilities()
  return (
    <p role={alert ? 'alert' : undefined}>
      {serverUnavailableText[reason]}
      {reason === 'apple-business-not-connected' &&
      hasFleetCapability('governance.read') ? (
        <>
          {' '}
          <Link to={appleBusinessSetupHref}>
            Connect it in Settings, Setup, Apple Business
          </Link>
          .
        </>
      ) : null}
    </p>
  )
}

const policyAllowNeedsEscrow =
  'Allowing needs a bypass code escrowed from this device’s current enrolment. Without one, a user could turn on Activation Lock with a personal Apple Account and the device could not be cleared.'

export const policyRefusals = {
  conflict: `The server refused: ${policyAllowNeedsEscrow} The enrolment may also no longer be active, or this request conflicts with an earlier one. Nothing was queued.`,
  forbidden:
    'This needs a current Owner or Admin session with a recent confirmation from your identity provider. Nothing was queued.',
  invalid:
    'This device cannot take the setting. It must be a supervised iPhone, iPad or Mac whose enrolment allows Settings commands. Nothing was queued.',
  unavailable:
    'The request was not accepted. Refresh the Activation Lock state and try again.',
} as const

const policyAccepted =
  'Request accepted into the queue. Device acknowledgement is still pending and does not prove the effect.'

function status(error: unknown): number | null {
  return error instanceof OwnerApiError ? error.status : null
}

function revealRefusal(error: unknown): string {
  const code = status(error)
  if (code === 403) {
    const cause =
      error instanceof OwnerApiError &&
      error.failure?.cause.kind === 'http-status'
        ? error.failure.cause.code
        : ''
    if (cause === 'step-up-required') return revealRefusals.stepUp
    return revealRefusals.forbidden
  }
  // One 409 covers a device with no code and a code replaced mid-reveal.
  if (code === 409) return revealRefusals.noCurrentCode
  return revealRefusals.unknown
}

export function ActivationLockSection({
  enrolmentId,
  deviceName,
  api,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly api: ActivationLockApi
}) {
  const { administrativeAuthority, hasCapability } = useCapabilities()
  const [state, setState] = useState<
    | { readonly kind: 'loading' }
    | { readonly kind: 'failed' }
    | { readonly kind: 'ready'; readonly status: MDMActivationLockStatus }
  >({ kind: 'loading' })
  const [source, setSource] = useState<'server' | 'device' | null>(null)
  const generation = useRef(0)
  const headingId = useId()
  const load = useCallback(async () => {
    const request = ++generation.current
    setState({ kind: 'loading' })
    try {
      const next = await api.getMDMActivationLock(enrolmentId)
      if (request === generation.current)
        setState({ kind: 'ready', status: next })
    } catch {
      if (request === generation.current) setState({ kind: 'failed' })
    }
  }, [api, enrolmentId])
  // A late answer for an earlier load, or after unmount, is dropped.
  const invalidate = useCallback(() => {
    generation.current++
  }, [])
  useEffect(() => {
    void Promise.resolve().then(() => load())
    return invalidate
  }, [load, invalidate])
  if (!hasCapability('fleet.read')) return null
  const canReveal = hasCapability('device-secrets.reveal')
  const owner = administrativeAuthority
  // The authority that changes the mdm.ade.activationLock setting.
  const canLock = hasCapability('governance.mutate')
  return (
    <Panel>
      <section aria-labelledby={headingId}>
        <h2 id={headingId}>Activation Lock</h2>
        <p>
          The bypass code clears Activation Lock without the user’s Apple
          Account. The server fetches and stores it encrypted; this summary
          never contains it.
        </p>
        {state.kind === 'loading' ? (
          <p role="status">Loading Activation Lock state…</p>
        ) : state.kind === 'failed' ? (
          <>
            <p role="alert">
              The Activation Lock state could not be loaded. Nothing is shown
              until it is.
            </p>
            <Button variant="secondary" onClick={() => void load()}>
              Retry Activation Lock state
            </Button>
          </>
        ) : (
          <ActivationLockSummary
            status={state.status}
            enrolmentId={enrolmentId}
            deviceName={deviceName}
            api={api}
            canReveal={canReveal}
            canLock={canLock}
            owner={owner}
            onReveal={setSource}
            onRefresh={() => void load()}
          />
        )}
        {canReveal ? (
          <RevealDialog
            key={enrolmentId + source}
            source={source ?? 'device'}
            open={source !== null}
            enrolmentId={enrolmentId}
            deviceName={deviceName}
            api={api}
            onClose={() => setSource(null)}
          />
        ) : null}
      </section>
    </Panel>
  )
}

function ActivationLockSummary({
  status: current,
  enrolmentId,
  deviceName,
  api,
  canReveal,
  canLock,
  owner,
  onReveal,
  onRefresh,
}: {
  readonly status: MDMActivationLockStatus
  readonly enrolmentId: string
  readonly deviceName: string
  readonly api: ActivationLockApi
  readonly canReveal: boolean
  readonly canLock: boolean
  readonly owner: boolean
  readonly onReveal: (source: 'device' | 'server') => void
  readonly onRefresh: () => void
}) {
  const revealReasonId = useId()
  const [confirming, setConfirming] = useState(false)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const [refusal, setRefusal] =
    useState<MDMActivationLockServerUnavailable | null>(null)
  const enable = async () => {
    if (busy || !confirming) return
    setBusy(true)
    try {
      await api.enableServerActivationLock(
        enrolmentId,
        current.serverCode?.confirmationId,
      )
      onRefresh()
    } catch (error) {
      setRefusal(refusedReason(error))
      setFailed(true)
    } finally {
      setBusy(false)
      setConfirming(false)
    }
  }
  const escrowed = current.escrowedAt !== null
  const mac = current.macObservation
  return (
    <>
      <dl>
        <dt>Bypass code custody</dt>
        <dd>{custodyText[current.custody]}</dd>
        <dt>Retrieval window</dt>
        <dd>
          {current.windowStartedAt === null || current.windowEndsAt === null ? (
            'No open window'
          ) : (
            <>
              <Timestamp
                value={{ kind: 'rfc3339', value: current.windowStartedAt }}
              />{' '}
              to{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: current.windowEndsAt }}
              />
            </>
          )}
        </dd>
        <dt>Escrowed</dt>
        <dd>
          {current.escrowedAt === null ? (
            'No bypass code is escrowed'
          ) : (
            <Timestamp value={{ kind: 'rfc3339', value: current.escrowedAt }} />
          )}
        </dd>
        <dt>Escrowed code is current</dt>
        <dd>
          {!escrowed
            ? 'Not applicable'
            : current.escrowCurrent
              ? 'Yes, from this device’s current enrolment'
              : 'No. It is from an earlier enrolment; the device may now hold a newer code that has not been fetched.'}
        </dd>
        <dt>{mac === null ? 'Device report' : 'Mac Activation Lock status'}</dt>
        <dd>
          {mac !== null ? (
            <>
              {macLockText[mac.state]}
              {mac.source === 'apple-business' && (
                <>
                  . Last read from Apple Business{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: mac.observedAt }}
                  />
                </>
              )}
            </>
          ) : current.activationLockEnabled === null ||
            current.activationLockObservedAt === null ? (
            'Not reported'
          ) : (
            <>
              {current.activationLockEnabled
                ? 'Activation Lock is on'
                : 'Activation Lock is off'}
              . Observed{' '}
              <Timestamp
                value={{
                  kind: 'rfc3339',
                  value: current.activationLockObservedAt,
                }}
              />
            </>
          )}
        </dd>
      </dl>
      <Button variant="secondary" onClick={onRefresh}>
        Refresh Activation Lock state
      </Button>
      {canReveal && (escrowed || !current.serverCode) ? (
        <>
          <Button
            variant="destructive"
            disabled={!escrowed}
            aria-describedby={revealReasonId}
            onClick={() => onReveal('device')}
          >
            Reveal bypass code
          </Button>
          <p id={revealReasonId}>
            {escrowed
              ? 'Each reveal needs a reason and a recent confirmation of your sign-in, and is recorded in the audit log.'
              : 'Nothing to reveal: no bypass code is escrowed for this device.'}
          </p>
        </>
      ) : null}
      {current.serverCode ? (
        <>
          <h3>Organisation-linked Activation Lock</h3>
          <p>
            {
              {
                enabled: 'Apple confirmed the last enable request.',
                refused: 'Apple refused the last enable request.',
                unknown: 'Apple did not confirm the last enable request.',
                pending: 'The last enable request is awaiting a result.',
              }[current.serverCode.outcome]
            }{' '}
            The current lock state may have changed.
          </p>
          {!current.serverCode.escrowCurrent ? (
            <p>The server code belongs to an earlier enrolment.</p>
          ) : null}
          {canReveal ? (
            <Button variant="destructive" onClick={() => onReveal('server')}>
              Reveal server bypass code
            </Button>
          ) : null}
        </>
      ) : null}
      {current.serverUnavailable !== undefined ? (
        <>
          {current.serverCode ? null : (
            <h3>Organisation-linked Activation Lock</h3>
          )}
          <ServerUnavailableNotice reason={current.serverUnavailable} />
        </>
      ) : null}
      {canLock && current.serverEligible ? (
        <>
          <Button
            variant="destructive"
            disabled={busy || failed}
            onClick={() => setConfirming(true)}
          >
            {current.serverCode
              ? 'Retry organisation-linked Activation Lock'
              : 'Enable organisation-linked Activation Lock'}
          </Button>
          {failed && refusal !== null ? (
            <ServerUnavailableNotice reason={refusal} alert />
          ) : failed ? (
            <p role="alert">
              The request could not be confirmed. Refresh Activation Lock state
              before trying again.
            </p>
          ) : null}
          <Dialog
            open={confirming}
            title={`Enable organisation-linked Activation Lock on ${deviceName}?`}
            onClose={() => {
              if (!busy) setConfirming(false)
            }}
            actions={
              <>
                <Button
                  variant="secondary"
                  disabled={busy}
                  onClick={() => setConfirming(false)}
                >
                  Cancel
                </Button>
                <Button
                  variant="destructive"
                  disabled={busy}
                  onClick={() => void enable()}
                >
                  Enable Activation Lock
                </Button>
              </>
            }
          >
            <p>
              Apple will link this device to your organisation. After an erase,
              reactivation may require the server bypass code.
            </p>
            {current.serverCode ? (
              <p>
                Apple did not confirm the previous request. This request will
                reuse the same encrypted code.
              </p>
            ) : null}
          </Dialog>
        </>
      ) : null}
      {owner ? (
        <ActivationLockPolicy
          key={enrolmentId}
          enrolmentId={enrolmentId}
          deviceName={deviceName}
          status={current}
          api={api}
        />
      ) : null}
    </>
  )
}

// Owner or Admin only, as on the server. Allowing user Activation Lock is refused here
// for the same reason the server answers 409: no bypass code from the current
// enrolment is escrowed. The server still decides.
function ActivationLockPolicy({
  enrolmentId,
  deviceName,
  status: current,
  api,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly status: MDMActivationLockStatus
  readonly api: ActivationLockApi
}) {
  const [selected, setSelected] = useState<boolean | null>(null)
  const [busy, setBusy] = useState(false)
  const [commandUuid, setCommandUuid] = useState<string | null>(null)
  const [failure, setFailure] = useState('')
  const key = useRef<string | null>(null)
  const allowReasonId = useId()
  const allowReady = current.escrowedAt !== null && current.escrowCurrent
  const close = () => {
    if (busy) return
    setSelected(null)
    setFailure('')
    key.current = null
  }
  const open = (allowed: boolean) => {
    if (busy || (allowed && !allowReady)) return
    key.current = crypto.randomUUID()
    setCommandUuid(null)
    setFailure('')
    setSelected(allowed)
  }
  const confirm = async () => {
    if (selected === null || key.current === null || busy) return
    setBusy(true)
    setFailure('')
    try {
      setCommandUuid(
        await api.setActivationLockPolicy(enrolmentId, selected, key.current),
      )
      setSelected(null)
      key.current = null
    } catch (error) {
      const code = status(error)
      setFailure(
        code === 409
          ? policyRefusals.conflict
          : code === 401 || code === 403
            ? policyRefusals.forbidden
            : code === 400
              ? policyRefusals.invalid
              : policyRefusals.unavailable,
      )
    } finally {
      setBusy(false)
    }
  }
  return (
    <section aria-label="User Activation Lock policy">
      <h3>User Activation Lock</h3>
      <p>
        Owner or Admin only. Sets whether a user may turn on Activation Lock
        with their own Apple Account while this supervised device is managed.
      </p>
      <ul>
        <li>
          <Button
            variant="secondary"
            disabled={busy || !allowReady}
            aria-describedby={allowReasonId}
            onClick={() => open(true)}
          >
            Allow user Activation Lock
          </Button>
          <p id={allowReasonId}>
            {allowReady
              ? 'A bypass code from the current enrolment is escrowed, so the device can still be cleared.'
              : `Unavailable. ${policyAllowNeedsEscrow}`}
          </p>
        </li>
        <li>
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => open(false)}
          >
            Disallow user Activation Lock
          </Button>
        </li>
      </ul>
      <p role="status">
        {commandUuid === null ? null : (
          <>
            {policyAccepted}{' '}
            <MDMCommandReceiptLink
              enrolmentId={enrolmentId}
              commandUuid={commandUuid}
            />
          </>
        )}
      </p>
      <Dialog
        open={selected !== null}
        title={
          selected === true
            ? `Allow user Activation Lock on ${deviceName}?`
            : `Disallow user Activation Lock on ${deviceName}?`
        }
        onClose={close}
        actions={
          <>
            <Button variant="secondary" disabled={busy} onClick={close}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={busy}
              onClick={() => void confirm()}
            >
              {selected === true ? 'Allow' : 'Disallow'}
            </Button>
          </>
        }
      >
        <p>
          The server queues a Settings command for this device only. A queued
          command does not prove the device applied it. It needs an Owner
          session with a recent confirmation from your identity provider.
        </p>
        {failure === '' ? null : <p role="alert">{failure}</p>}
      </Dialog>
    </section>
  )
}

type RevealStage =
  | { readonly kind: 'choose' }
  | { readonly kind: 'working' }
  | { readonly kind: 'refused'; readonly message: string }
  | { readonly kind: 'revealed'; readonly reveal: MDMActivationLockReveal }

// The code lives only in this dialog's state while it is open. Closing the
// dialog clears it; it is never stored, logged, cached or put in a URL, and
// showing it again needs another reason and another audited reveal.
function RevealDialog({
  source,
  open,
  enrolmentId,
  deviceName,
  api,
  onClose,
}: {
  readonly source: 'device' | 'server'
  readonly open: boolean
  readonly enrolmentId: string
  readonly deviceName: string
  readonly api: ActivationLockApi
  readonly onClose: () => void
}) {
  const [reason, setReason] = useState<MDMSecretRevealReasonCode | ''>('')
  const [stage, setStage] = useState<RevealStage>({ kind: 'choose' })
  const reasonId = useId()
  const codeId = useId()
  const active = useRef(true)
  useEffect(() => {
    active.current = true
    return () => {
      active.current = false
    }
  }, [])
  const close = () => {
    if (stage.kind === 'working') return
    setStage({ kind: 'choose' })
    setReason('')
    onClose()
  }
  const reveal = async () => {
    if (reason === '' || stage.kind === 'working') return
    setStage({ kind: 'working' })
    try {
      const revealed = await api.revealActivationLockBypassCodeInWindow(
        enrolmentId,
        reason,
        source,
      )
      if (active.current) setStage({ kind: 'revealed', reveal: revealed })
    } catch (error) {
      if (active.current)
        setStage({ kind: 'refused', message: revealRefusal(error) })
    }
  }
  return (
    <Dialog
      dirty={stage.kind !== 'revealed' && reason !== ''}
      open={open}
      title={
        source === 'server'
          ? `Reveal the server bypass code for ${deviceName}?`
          : `Reveal the Activation Lock bypass code for ${deviceName}?`
      }
      onClose={close}
      actions={
        stage.kind === 'revealed' ? (
          <Button variant="primary" onClick={close}>
            Done
          </Button>
        ) : (
          <>
            <Button
              variant="secondary"
              disabled={stage.kind === 'working'}
              onClick={close}
            >
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={reason === '' || stage.kind === 'working'}
              loading={stage.kind === 'working'}
              onClick={() => void reveal()}
            >
              Reveal
            </Button>
          </>
        )
      }
    >
      {stage.kind === 'revealed' ? (
        <>
          <p id={codeId}>
            Bypass code, shown once. Closing this dialog clears it; revealing it
            again is audited again.
          </p>
          <p>
            <code aria-describedby={codeId} data-testid="activation-lock-code">
              {stage.reveal.bypassCode}
            </code>
          </p>
          {stage.reveal.escrowCurrent ? null : (
            <p role="alert">
              This code is from an earlier enrolment of the device. The device
              may now hold a newer code that has not been fetched yet.
            </p>
          )}
          <p>
            Escrowed{' '}
            <Timestamp
              value={{ kind: 'rfc3339', value: stage.reveal.escrowedAt }}
            />
          </p>
        </>
      ) : (
        <>
          <p>
            Each reveal needs a reason and is recorded in the audit log. If your
            confirmation is no longer current, confirm your sign-in with your
            identity provider. You can reveal again without confirming while
            elevated access lasts.
          </p>
          <label htmlFor={reasonId}>Reason</label>
          <NativeSelect
            id={reasonId}
            value={reason}
            disabled={stage.kind === 'working'}
            onChange={(event) => {
              setReason(event.target.value as MDMSecretRevealReasonCode | '')
              if (stage.kind === 'refused') setStage({ kind: 'choose' })
            }}
          >
            <option value="">Choose a reason</option>
            {mdmSecretRevealReasonCodes.map((code) => (
              <option key={code} value={code}>
                {reasonLabels[code]}
              </option>
            ))}
          </NativeSelect>
          {stage.kind === 'working' ? <p role="status">Revealing…</p> : null}
          {stage.kind === 'refused' ? (
            <p role="alert">{stage.message}</p>
          ) : null}
        </>
      )}
    </Dialog>
  )
}
