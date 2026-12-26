import { RevealedPasswordVersion } from './revealed-password-version'
import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import {
  mdmSecretRevealReasonCodes,
  type MDMRecoveryLockChange,
  type MDMRecoveryLockCredential,
  type MDMRecoveryLockReveal,
  type MDMRecoveryLockStatus,
  type MDMSecretRevealReasonCode,
  type OwnerApiClient,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  Dialog,
  Panel,
  Timestamp,
  type ConfirmationImpact,
} from '../../components'
import {
  AccessDetails,
  AccessField,
  AccessMessage,
  accessActionsClassName,
  accessCopyClassName,
} from '../access/access-presentation'
import { MDMCommandReceiptLink } from './MDMCommandHistory'
import { reasonLabels } from './activation-lock'
import {
  changeAccepted,
  operationLabels,
  readinessDescriptions,
  readinessLabels,
  recoveryLockChangeAvailability,
  recoveryLockChangeRefusal,
  recoveryLockRevealRefusal,
  recoveryLockSupportText,
  recoveryLockVersionAvailability,
  refreshedState,
  refreshingState,
  shortCredentialId,
  stateDescriptions,
  stateLabels,
  stateTones,
} from './recovery-lock-state'

type RecoveryLockApi = Pick<
  OwnerApiClient,
  | 'getMDMRecoveryLock'
  | 'requestMDMRecoveryLockChange'
  | 'revealMDMRecoveryLockPassword'
>

const confirmations: Record<
  MDMRecoveryLockChange['operation'],
  {
    readonly title: (device: string) => string
    readonly actionLabel: string
    readonly impact: ConfirmationImpact
  }
> = {
  set: {
    title: (device) => `Set a Recovery Lock on ${device}?`,
    actionLabel: 'Set Recovery Lock',
    impact: {
      kind: 'fleet-change',
      description:
        'The server generates the password, stores it encrypted and queues SetRecoveryLock for the Mac. When the Mac accepts it, the server queues VerifyRecoveryLock to confirm the password. A queued request does not prove the Mac applied it.',
    },
  },
  rotate: {
    title: (device) => `Rotate the Recovery Lock on ${device}?`,
    actionLabel: 'Rotate Recovery Lock',
    impact: {
      kind: 'fleet-change',
      description:
        'The server generates a new password and presents the current one to the Mac in SetRecoveryLock. The current password stays current until the Mac confirms the new one. A queued request does not prove the Mac applied it.',
    },
  },
  clear: {
    title: (device) => `Clear the Recovery Lock on ${device}?`,
    actionLabel: 'Clear Recovery Lock',
    impact: {
      kind: 'irreversible',
      description:
        'The server presents the current password to the Mac and asks it to remove the Recovery Lock. The removed password stays revealable until the Mac reports the lock off.',
      notUndone:
        'The console cannot restore the lock. Setting a Recovery Lock again generates a new password.',
    },
  },
  verify: {
    title: (device) => `Verify the Recovery Lock password on ${device}?`,
    actionLabel: 'Verify password',
    impact: {
      kind: 'fleet-change',
      description:
        'The server asks the Mac to confirm this version’s password with VerifyRecoveryLock. Use it when the outcome of an earlier change is uncertain. It changes nothing on the Mac.',
    },
  },
  adopt: {
    title: (device) => `Adopt the stored Recovery Lock password on ${device}?`,
    actionLabel: 'Adopt password',
    impact: {
      kind: 'fleet-change',
      description:
        'The server presents this stored password, from an earlier enrolment of the Mac, to the Mac in VerifyRecoveryLock. Only if the Mac confirms it does a copy for the current enrolment become current. It changes nothing on the Mac.',
    },
  },
}

const blastRadius =
  'This Mac only: its device-channel enrolment. No other device is affected.'

type LoadState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'ready'; readonly status: MDMRecoveryLockStatus }

// Status is readable with fleet.read. The server checks the Owner or Admin role and
// recent confirmation on every change and reveal. The password lives only
// inside the open reveal dialog.
export function RecoveryLockSection({
  enrolmentId,
  deviceName,
  api,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly api: RecoveryLockApi
}) {
  const { administrativeAuthority, hasCapability } = useCapabilities()
  const [state, setState] = useState<LoadState>({ kind: 'loading' })
  const [refreshNote, setRefreshNote] = useState('')
  const [pending, setPending] = useState<MDMRecoveryLockChange | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState('')
  // Whether the failure shown says the state is stale, so it can report the
  // refresh that follows it, and where that refresh stands.
  const [failureRefreshes, setFailureRefreshes] = useState(false)
  const [revealRefreshes, setRevealRefreshes] = useState(false)
  const [refresh, setRefresh] = useState<
    'idle' | 'refreshing' | 'done' | 'failed'
  >('idle')
  const [receipt, setReceipt] = useState<{
    readonly enrolmentId: string
    readonly commandUuid: string
  } | null>(null)
  const [sessionRefusal, setSessionRefusal] = useState('')
  const [reveal, setReveal] = useState<MDMRecoveryLockCredential | null>(null)
  const generation = useRef(0)
  const key = useRef<string | null>(null)
  const inFlight = useRef(false)
  const headingId = useId()
  const load = useCallback(
    async (quiet = false) => {
      const request = ++generation.current
      if (!quiet) setState({ kind: 'loading' })
      else setRefresh('refreshing')
      try {
        const next = await api.getMDMRecoveryLock(enrolmentId)
        if (request !== generation.current) return
        setState({ kind: 'ready', status: next })
        setRefreshNote('')
        setRefresh('done')
      } catch {
        if (request !== generation.current) return
        setRefresh('failed')
        if (quiet)
          setRefreshNote(
            'The Recovery Lock state could not be refreshed. What is shown may be out of date; use Refresh Recovery Lock state.',
          )
        else setState({ kind: 'failed' })
      }
    },
    [api, enrolmentId],
  )
  // A late answer for an earlier load, or after unmount, is dropped.
  const invalidate = useCallback(() => {
    generation.current++
  }, [])
  useEffect(() => {
    void Promise.resolve().then(() => load())
    return invalidate
  }, [load, invalidate])
  if (!hasCapability('fleet.read')) return null
  const owner = administrativeAuthority

  const closeChange = () => {
    if (inFlight.current) return
    setPending(null)
    setFailure('')
    setFailureRefreshes(false)
    key.current = null
  }
  const openChange = (change: MDMRecoveryLockChange) => {
    if (busy) return
    key.current = crypto.randomUUID()
    setReceipt(null)
    setSessionRefusal('')
    setFailure('')
    setFailureRefreshes(false)
    setRefresh('idle')
    setPending(change)
  }
  const confirmChange = async () => {
    if (pending === null || key.current === null || busy || inFlight.current)
      return
    const change = pending
    inFlight.current = true
    setBusy(true)
    setFailure('')
    try {
      const { commandUuid } = await api.requestMDMRecoveryLockChange(
        enrolmentId,
        change,
        key.current,
      )
      setPending(null)
      key.current = null
      setReceipt({ enrolmentId, commandUuid })
      void load(true)
    } catch (error) {
      const refusal = recoveryLockChangeRefusal(change.operation, error)
      if (refusal.session) {
        // A session refusal ends this attempt; a new open gets a new key.
        setPending(null)
        key.current = null
        setSessionRefusal(refusal.message)
      } else {
        setFailure(refusal.message)
        setFailureRefreshes(refusal.refreshes)
      }
      void load(true)
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }
  // The refusal names the refresh only while it runs or once it has landed; a
  // failed refresh is reported by its own note instead.
  const refreshSuffix = (refreshes: boolean) =>
    !refreshes || refresh === 'idle' || refresh === 'failed'
      ? ''
      : ` ${refresh === 'refreshing' ? refreshingState : refreshedState}`
  const dialog = pending === null ? null : confirmations[pending.operation]
  const pendingVersion =
    pending !== null && 'credentialId' in pending
      ? pending.credentialId
      : undefined
  return (
    <Panel>
      <section aria-labelledby={headingId}>
        <h2 id={headingId}>Recovery Lock</h2>
        <p>
          The Recovery Lock password protects this Mac’s recovery environment.
          The server generates it, stores it encrypted and shows it only to an
          Owner on request; this summary never contains it.
        </p>
        {state.kind === 'loading' ? (
          <DataLoadingState label="Loading Recovery Lock state" rows={3} />
        ) : state.kind === 'failed' ? (
          <DataErrorState
            subject="Recovery Lock state"
            unchanged="Nothing is shown until it is."
            action={
              <Button variant="secondary" onClick={() => void load()}>
                Retry Recovery Lock state
              </Button>
            }
          />
        ) : (
          <RecoveryLockView
            status={state.status}
            owner={owner}
            busy={busy}
            onChange={openChange}
            onReveal={(credential) => {
              setReceipt(null)
              setSessionRefusal('')
              setRevealRefreshes(false)
              setRefresh('idle')
              setReveal(credential)
            }}
            onRefresh={() => void load()}
          />
        )}
        {refreshNote === '' ? null : (
          <AccessMessage failed>{refreshNote}</AccessMessage>
        )}
        {receipt?.enrolmentId === enrolmentId ? (
          <AccessMessage failed={false}>
            {changeAccepted} <MDMCommandReceiptLink {...receipt} />
          </AccessMessage>
        ) : null}
        {sessionRefusal === '' ? null : (
          <AccessMessage failed>{sessionRefusal}</AccessMessage>
        )}
        <ConfirmWithBlastRadius
          open={pending !== null}
          title={
            dialog === null || pending === null ? '' : dialog.title(deviceName)
          }
          actionLabel={dialog === null ? '' : dialog.actionLabel}
          object={{
            kind: 'MDM enrolment',
            name: `${deviceName} enrolment ${enrolmentId}`,
          }}
          blastRadius={
            pendingVersion === undefined
              ? blastRadius
              : `${blastRadius} Password version ${shortCredentialId(pendingVersion)}.`
          }
          impact={
            dialog === null
              ? { kind: 'fleet-change', description: '' }
              : dialog.impact
          }
          busy={busy}
          onCancel={closeChange}
          onConfirm={() => void confirmChange()}
        >
          <p>
            Only Owners and Admins can make this change. If asked, confirm your
            sign-in without leaving this page.
          </p>
          {failure === '' ? null : (
            <p role="alert">
              {failure}
              {refreshSuffix(failureRefreshes)}
            </p>
          )}
        </ConfirmWithBlastRadius>
        {reveal === null ? null : (
          <RevealDialog
            key={reveal.credentialId}
            enrolmentId={enrolmentId}
            deviceName={deviceName}
            credential={reveal}
            api={api}
            refreshSuffix={refreshSuffix(revealRefreshes)}
            onClose={() => setReveal(null)}
            onRefused={(refusal) => {
              setRevealRefreshes(refusal.refreshes)
              void load(true)
              if (!refusal.session) return
              setReveal(null)
              setSessionRefusal(refusal.message)
            }}
          />
        )}
      </section>
    </Panel>
  )
}

// The pure view of one status: every state it can report, and the Owner
// controls only for an Owner or Admin.
export function RecoveryLockView({
  status,
  owner,
  busy,
  onChange,
  onReveal,
  onRefresh,
}: {
  readonly status: MDMRecoveryLockStatus
  readonly owner: boolean
  readonly busy: boolean
  readonly onChange: (change: MDMRecoveryLockChange) => void
  readonly onReveal: (credential: MDMRecoveryLockCredential) => void
  readonly onRefresh: () => void
}) {
  const changes = (['set', 'rotate', 'clear'] as const).map((operation) => ({
    operation,
    availability: recoveryLockChangeAvailability(operation, status),
  }))
  return (
    <>
      <AccessDetails
        rows={[
          ['Support', recoveryLockSupportText(status)],
          [
            'Device report',
            status.enabled === null || status.observedAt === null ? (
              'Not reported'
            ) : (
              <>
                {status.enabled
                  ? 'Recovery Lock is on'
                  : 'Recovery Lock is off'}
                . Observed{' '}
                <Timestamp
                  value={{ kind: 'rfc3339', value: status.observedAt }}
                />
              </>
            ),
          ],
          [
            'Recovery readiness',
            <>
              <Badge tone={status.readiness.ready ? 'success' : 'warn'}>
                {status.readiness.ready ? 'Ready' : 'Not ready'}
              </Badge>{' '}
              {readinessLabels[status.readiness.credential]}.{' '}
              {readinessDescriptions[status.readiness.credential]}
            </>,
          ],
        ]}
      />
      <h3>Password versions</h3>
      {status.credentials.length === 0 ? (
        <p>No Recovery Lock password has been set for this Mac.</p>
      ) : (
        <ul className="m-0 flex list-none flex-col gap-4 p-0">
          {status.credentials.map((credential) => (
            <CredentialVersion
              key={credential.credentialId}
              credential={credential}
              status={status}
              owner={owner}
              busy={busy}
              onChange={onChange}
              onReveal={onReveal}
            />
          ))}
        </ul>
      )}
      <div className={accessActionsClassName}>
        <Button variant="secondary" onClick={onRefresh}>
          Refresh Recovery Lock state
        </Button>
      </div>
      {owner ? (
        <section aria-label="Recovery Lock changes">
          <h3>Change the Recovery Lock</h3>
          <p className={accessCopyClassName}>
            Only Owners and Admins can make changes. If asked, confirm your
            sign-in without leaving this page. The server generates every
            password; the request never carries one.
          </p>
          <ul className="m-0 flex list-none flex-col gap-3 p-0">
            {changes.map(({ operation, availability }) => (
              <li key={operation}>
                <Button
                  variant={operation === 'clear' ? 'destructive' : 'secondary'}
                  disabled={busy || !availability.available}
                  disabledReason={availability.reason ?? undefined}
                  onClick={() => onChange({ operation })}
                >
                  {operation === 'set'
                    ? 'Set Recovery Lock'
                    : operation === 'rotate'
                      ? 'Rotate Recovery Lock'
                      : 'Clear Recovery Lock'}
                </Button>
              </li>
            ))}
          </ul>
        </section>
      ) : (
        <p className={accessCopyClassName}>
          Changing or revealing the Recovery Lock is for Owners and Admins only.
        </p>
      )}
    </>
  )
}

function CredentialVersion({
  credential,
  status,
  owner,
  busy,
  onChange,
  onReveal,
}: {
  readonly credential: MDMRecoveryLockCredential
  readonly status: MDMRecoveryLockStatus
  readonly owner: boolean
  readonly busy: boolean
  readonly onChange: (change: MDMRecoveryLockChange) => void
  readonly onReveal: (credential: MDMRecoveryLockCredential) => void
}) {
  const id = shortCredentialId(credential.credentialId)
  const reveal = recoveryLockVersionAvailability('reveal', credential, status)
  const verify = recoveryLockVersionAvailability('verify', credential, status)
  const adopt = recoveryLockVersionAvailability('adopt', credential, status)
  const stale = !credential.generationCurrent && credential.revealable
  const uncertain =
    credential.state === 'uncertain' && credential.operation !== 'clear'
  const suffix = <span className="sr-only"> for version {id}</span>
  return (
    <li>
      <AccessDetails
        rows={[
          [
            'Version',
            <>
              <code>{id}</code> · {operationLabels[credential.operation]}
            </>,
          ],
          [
            'State',
            <>
              <Badge tone={stateTones[credential.state]}>
                {stateLabels[credential.state]}
              </Badge>{' '}
              {stale ? <Badge tone="warn">Stale</Badge> : null}{' '}
              {stateDescriptions[credential.state]}
            </>,
          ],
          [
            'Requested',
            <Timestamp
              key="requested"
              value={{ kind: 'rfc3339', value: credential.requestedAt }}
            />,
          ],
          [
            'Resolved',
            credential.resolvedAt === null ? (
              'Not resolved'
            ) : (
              <Timestamp
                key="resolved"
                value={{ kind: 'rfc3339', value: credential.resolvedAt }}
              />
            ),
          ],
          [
            'Enrolment',
            credential.generationCurrent
              ? 'From the Mac’s current enrolment'
              : 'Stale. From an earlier enrolment or authentication of this Mac.',
          ],
        ]}
      />
      {owner ? (
        <ul className="m-0 mt-2 flex list-none flex-wrap items-start gap-2 p-0">
          {credential.revealable ? (
            <li>
              <Button
                variant="secondary"
                disabled={busy || !reveal.available}
                onClick={() => onReveal(credential)}
              >
                Reveal password{suffix}
              </Button>
            </li>
          ) : null}
          {uncertain ? (
            <li>
              <Button
                variant="secondary"
                disabled={busy || !verify.available}
                disabledReason={verify.reason ?? undefined}
                onClick={() =>
                  onChange({
                    operation: 'verify',
                    credentialId: credential.credentialId,
                  })
                }
              >
                Verify password{suffix}
              </Button>
            </li>
          ) : null}
          {stale && credential.operation !== 'clear' ? (
            <li>
              <Button
                variant="secondary"
                disabled={busy || !adopt.available}
                disabledReason={adopt.reason ?? undefined}
                onClick={() =>
                  onChange({
                    operation: 'adopt',
                    credentialId: credential.credentialId,
                  })
                }
              >
                Adopt password{suffix}
              </Button>
            </li>
          ) : null}
        </ul>
      ) : null}
    </li>
  )
}

type RevealStage =
  | { readonly kind: 'choose' }
  | { readonly kind: 'working' }
  | { readonly kind: 'refused'; readonly message: string }
  | { readonly kind: 'revealed'; readonly reveal: MDMRecoveryLockReveal }

// The password lives only in this dialog's state while it is open. The dialog
// is mounted only while open, so closing it, or leaving the page, discards the
// value. It is never stored, logged, cached or put in a URL, and showing it
// again needs another reason and writes another audit event.
function RevealDialog({
  enrolmentId,
  deviceName,
  credential,
  api,
  onClose,
  refreshSuffix,
  onRefused,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly credential: MDMRecoveryLockCredential
  readonly api: RecoveryLockApi
  readonly onClose: () => void
  readonly refreshSuffix: string
  readonly onRefused: (refusal: {
    readonly refreshes: boolean
    readonly message: string
    readonly session: boolean
  }) => void
}) {
  const [reason, setReason] = useState<MDMSecretRevealReasonCode | ''>('')
  const [stage, setStage] = useState<RevealStage>({ kind: 'choose' })
  const passwordId = useId()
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
      const revealed = await api.revealMDMRecoveryLockPassword(
        enrolmentId,
        credential.credentialId,
        reason,
      )
      if (active.current) setStage({ kind: 'revealed', reveal: revealed })
    } catch (error) {
      if (!active.current) return
      const refusal = recoveryLockRevealRefusal(error)
      setStage({ kind: 'refused', message: refusal.message })
      onRefused(refusal)
    }
  }
  return (
    <Dialog
      dirty={stage.kind !== 'revealed' && reason !== ''}
      open
      title={`Reveal the Recovery Lock password for ${deviceName}?`}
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
              Reveal password
            </Button>
          </>
        )
      }
    >
      {stage.kind === 'revealed' ? (
        <>
          <p id={passwordId}>
            Password, shown once. Closing this dialog clears it; revealing it
            again needs another reason and is audited again.
          </p>
          <p>
            <code
              aria-describedby={passwordId}
              data-testid="recovery-lock-password"
            >
              {stage.reveal.password}
            </code>
          </p>
          {stage.reveal.generationCurrent ? null : (
            <p role="alert">
              This password is from an earlier enrolment or authentication of
              the Mac. Verify it with an adoption before relying on it.
            </p>
          )}
          <RevealedPasswordVersion
            version={shortCredentialId(stage.reveal.credentialId)}
            state={stage.reveal.state}
            label={stateLabels[stage.reveal.state]}
          />
        </>
      ) : (
        <>
          <p>
            Only Owners and Admins can reveal a password. Each reveal needs a
            reason and is recorded in the audit log. If asked, confirm your
            sign-in without leaving this page. Version{' '}
            {shortCredentialId(credential.credentialId)} (
            {stateLabels[credential.state].toLowerCase()}).
          </p>
          <AccessField id={`${passwordId}-reason`} label="Reason">
            <NativeSelect
              value={reason}
              disabled={stage.kind === 'working'}
              onChange={(event) => {
                setReason(event.target.value as MDMSecretRevealReasonCode | '')
                if (stage.kind === 'refused') setStage({ kind: 'choose' })
              }}
            >
              <NativeSelectOption value="">Choose a reason</NativeSelectOption>
              {mdmSecretRevealReasonCodes.map((code) => (
                <NativeSelectOption key={code} value={code}>
                  {reasonLabels[code]}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </AccessField>
          {stage.kind === 'working' ? (
            <p role="status">Revealing the password…</p>
          ) : null}
          {stage.kind === 'refused' ? (
            <p role="alert">
              {stage.message}
              {refreshSuffix}
            </p>
          ) : null}
        </>
      )}
    </Dialog>
  )
}
