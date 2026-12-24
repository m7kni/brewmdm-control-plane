import { RevealedPasswordVersion } from './revealed-password-version'
import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import {
  mdmSecretRevealReasonCodes,
  OwnerApiError,
  type MDMLocalAdminCredential,
  type MDMLocalAdminReveal,
  type MDMLocalAdminRotationBlock,
  type MDMLocalAdminState,
  type MDMLocalAdminStatus,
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
} from '../../components'
import { consoleAPIErrorIsStepUp } from '../../lib/console-api-error'
import {
  AccessDetails,
  AccessField,
  AccessMessage,
  accessActionsClassName,
  accessCopyClassName,
} from '../access/access-presentation'
import { MDMCommandReceiptLink } from './MDMCommandHistory'
import { reasonLabels } from './activation-lock'

type LocalAdminApi = Pick<
  OwnerApiClient,
  | 'getMDMLocalAdmin'
  | 'requestMDMLocalAdminRotation'
  | 'revealMDMLocalAdminPassword'
>

export const localAdminStateLabels: Record<MDMLocalAdminState, string> = {
  pending: 'Pending',
  current: 'Current',
  superseded: 'Superseded',
  failed: 'Failed',
  uncertain: 'Uncertain',
}

const stateTones: Record<
  MDMLocalAdminState,
  'success' | 'warn' | 'danger' | 'neutral'
> = {
  pending: 'neutral',
  current: 'success',
  superseded: 'neutral',
  failed: 'danger',
  uncertain: 'warn',
}

export const localAdminStateDescriptions: Record<MDMLocalAdminState, string> = {
  pending: 'Queued for the Mac; it has not answered yet.',
  current: 'The Mac accepted this password.',
  superseded:
    'A later password replaced it. It stays revealable because macOS keeps the old password for FileVault and secure-token prompts if the account already held a secure token.',
  failed:
    'The Mac refused it or it was never sent. The Mac never held it, so it cannot be revealed.',
  uncertain:
    'It was sent but never answered. The Mac may hold this password or the previous one; both stay revealable.',
}

export const localAdminRotationBlockText: Record<
  MDMLocalAdminRotationBlock,
  string
> = {
  'no-managed-account':
    'This Mac has no managed administrator created by BrewMDM during Setup Assistant. Apple only lets MDM change the password of an administrator it created, so rotation is not supported here.',
  'change-open': 'A creation or rotation is still waiting for the Mac.',
  'account-guid-unknown':
    'The Mac has not reported the managed administrator’s account identifier since it last enrolled. Request inventory, then try again.',
  'generation-unknown':
    'The Mac has no current enrolment authentication on record.',
  'rotation-not-confirmed':
    'The Mac refused or did not answer the last automatic rotation. You can still reveal the previous password. BrewMDM will retry.',
}

// A version from an earlier enrolment or MDM Authenticate generation of the
// Mac is never shown as the password the Mac relies on now, whatever its
// stored state: it may describe an account a wipe removed.
export function localAdminVersionPresentation(credential: {
  readonly state: MDMLocalAdminState
  readonly generationCurrent: boolean
}): {
  readonly label: string
  readonly tone: 'success' | 'warn' | 'danger' | 'neutral'
  readonly description: string
} {
  if (!credential.generationCurrent && credential.state !== 'failed')
    return {
      label: 'Earlier enrolment',
      tone: 'warn',
      description: `From an earlier enrolment of this Mac (stored as ${localAdminStateLabels[credential.state].toLowerCase()}). The Mac may no longer hold this password; it stays revealable.`,
    }
  return {
    label: localAdminStateLabels[credential.state],
    tone: stateTones[credential.state],
    description: localAdminStateDescriptions[credential.state],
  }
}

const operationLabels = {
  create: 'Created in Setup Assistant',
  rotate: 'Rotation',
}

function shortId(id: string): string {
  return id.slice(0, 8)
}

function refusal(error: unknown, action: 'rotation' | 'reveal'): string {
  const code = error instanceof OwnerApiError ? error.status : null
  const nothing =
    action === 'rotation' ? 'Nothing was queued.' : 'Nothing was revealed.'
  if (code === 401)
    return `This browser session is no longer active. Sign in again with your organisation account, then retry. ${nothing}`
  if (code === 403) {
    const failure = error instanceof OwnerApiError ? error.failure : null
    if (failure !== null && consoleAPIErrorIsStepUp(failure))
      return `${nothing} Try again and confirm with your identity provider when asked. You stay signed in.`
    return `Not authorised. This session is not permitted to complete the ${action}. ${nothing}`
  }
  if (code === 409)
    return `The managed administrator changed since this page loaded. Refresh and try again. ${nothing}`
  if (code === 400)
    return action === 'rotation'
      ? `The rotation was refused as ineligible. ${nothing}`
      : `The reveal request was refused as invalid. ${nothing}`
  return action === 'rotation'
    ? 'The outcome of the rotation is unknown. Refresh to check it; retrying sends the same request, which the server applies only once.'
    : 'The reveal outcome is unknown. The password was not shown. The server may have recorded the reveal in the audit log.'
}

type LoadState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed'; readonly enrolmentId: string }
  | { readonly kind: 'ready'; readonly status: MDMLocalAdminStatus }

// Every loaded status, notice and open dialog is tagged with the enrolment it
// belongs to. When the section is shown for another Mac without unmounting,
// anything tagged for the previous one is not shown: the status reads as
// loading and its rotation or reveal dialog is closed.
export function forEnrolment<T extends { readonly enrolmentId: string }>(
  enrolmentId: string,
  value: T | null,
): T | null {
  return value !== null && value.enrolmentId === enrolmentId ? value : null
}

export function visibleLoadState(
  enrolmentId: string,
  state: LoadState,
): LoadState {
  if (state.kind === 'loading') return state
  const owner =
    state.kind === 'ready' ? state.status.enrolmentId : state.enrolmentId
  return owner === enrolmentId ? state : { kind: 'loading' }
}

// The value-free status and the password controls have separate permissions.
// The password lives only inside the open reveal dialog.
export function LocalAdminSection({
  enrolmentId,
  deviceName,
  api,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly api: LocalAdminApi
}) {
  const { hasCapability } = useCapabilities()
  const canUsePasswords = hasCapability('device-secrets.reveal')
  const [loaded, setState] = useState<LoadState>({ kind: 'loading' })
  const [confirmingFor, setConfirming] = useState<{
    readonly enrolmentId: string
  } | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState('')
  const [receiptFor, setReceipt] = useState<{
    readonly enrolmentId: string
    readonly commandUuid: string
  } | null>(null)
  const [revealFor, setReveal] = useState<{
    readonly enrolmentId: string
    readonly credential: MDMLocalAdminCredential
  } | null>(null)
  const state = visibleLoadState(enrolmentId, loaded)
  const confirming =
    canUsePasswords && forEnrolment(enrolmentId, confirmingFor) !== null
  const receipt = forEnrolment(enrolmentId, receiptFor)
  const reveal = canUsePasswords
    ? (forEnrolment(enrolmentId, revealFor)?.credential ?? null)
    : null
  const activeRead = useRef<{
    readonly enrolmentId: string
    readonly api: LocalAdminApi
    active: boolean
    revision: number
  } | null>(null)
  const key = useRef<string | null>(null)
  const headingId = useId()
  const load = useCallback(async () => {
    const read = activeRead.current
    if (!read?.active || read.enrolmentId !== enrolmentId || read.api !== api)
      return
    const request = ++read.revision
    try {
      const next = await api.getMDMLocalAdmin(enrolmentId)
      if (read.active && request === read.revision)
        setState({ kind: 'ready', status: next })
    } catch {
      if (read.active && request === read.revision)
        setState({ kind: 'failed', enrolmentId })
    }
  }, [api, enrolmentId])
  useEffect(() => {
    const read = { enrolmentId, api, active: true, revision: 0 }
    activeRead.current = read
    void Promise.resolve().then(() => {
      if (read.active) return load()
    })
    return () => {
      read.active = false
    }
  }, [api, enrolmentId, load])
  if (!hasCapability('fleet.read')) return null
  const rotate = async () => {
    if (!canUsePasswords || key.current === null || busy) return
    setBusy(true)
    setFailure('')
    try {
      const { commandUuid } = await api.requestMDMLocalAdminRotation(
        enrolmentId,
        key.current,
      )
      key.current = null
      setConfirming(null)
      setReceipt({ enrolmentId, commandUuid })
    } catch (error) {
      setFailure(refusal(error, 'rotation'))
    } finally {
      // load checks that the originating Mac still owns the status read.
      void load()
      setBusy(false)
    }
  }
  return (
    <Panel>
      <section aria-labelledby={headingId}>
        <h2 id={headingId}>Managed administrator</h2>
        <p>
          BrewMDM creates this local administrator during Setup Assistant from
          the ADE profile’s policy. The server generates its password, stores it
          encrypted and shows it only on an authorised reveal. This summary
          never contains it.
        </p>
        {state.kind === 'loading' ? (
          <DataLoadingState label="Loading managed administrator" rows={3} />
        ) : state.kind === 'failed' ? (
          <DataErrorState
            subject="Managed administrator"
            unchanged="Nothing is shown until it is."
            action={
              <Button variant="secondary" onClick={() => void load()}>
                Retry managed administrator
              </Button>
            }
          />
        ) : (
          <LocalAdminView
            status={state.status}
            canUsePasswords={canUsePasswords}
            busy={busy}
            onRotate={() => {
              key.current = crypto.randomUUID()
              setFailure('')
              setReceipt(null)
              setConfirming({ enrolmentId })
            }}
            onReveal={(credential) => {
              setReceipt(null)
              setReveal({ enrolmentId, credential })
            }}
            onRefresh={() => void load()}
          />
        )}
        {receipt === null ? null : (
          <AccessMessage failed={false}>
            Rotation queued. The current password stays current until the Mac
            accepts the new one. <MDMCommandReceiptLink {...receipt} />
          </AccessMessage>
        )}
        <ConfirmWithBlastRadius
          open={confirming}
          title={`Rotate the managed administrator password on ${deviceName}?`}
          actionLabel="Rotate password"
          object={{
            kind: 'MDM enrolment',
            name: `${deviceName} enrolment ${enrolmentId}`,
          }}
          blastRadius="This Mac only: its managed local administrator account."
          impact={{
            kind: 'fleet-change',
            description:
              'The server generates a new password and queues SetAutoAdminPassword. If the Mac refuses or never answers, the current password stays current and revealable. If the account already holds a secure token, macOS changes only its login password: FileVault and secure-token prompts keep the old one.',
          }}
          busy={busy}
          onCancel={() => {
            if (busy) return
            key.current = null
            setConfirming(null)
            setFailure('')
          }}
          onConfirm={() => void rotate()}
        >
          <p>If asked, confirm your sign-in without leaving this page.</p>
          {failure === '' ? null : <p role="alert">{failure}</p>}
        </ConfirmWithBlastRadius>
        {reveal === null ? null : (
          <LocalAdminRevealDialog
            key={reveal.credentialId}
            enrolmentId={enrolmentId}
            deviceName={deviceName}
            credential={reveal}
            api={api}
            onClose={() => setReveal(null)}
          />
        )}
      </section>
    </Panel>
  )
}

export function LocalAdminView({
  status,
  canUsePasswords,
  busy,
  onRotate,
  onReveal,
  onRefresh,
}: {
  readonly status: MDMLocalAdminStatus
  readonly canUsePasswords: boolean
  readonly busy: boolean
  readonly onRotate: () => void
  readonly onReveal: (credential: MDMLocalAdminCredential) => void
  readonly onRefresh: () => void
}) {
  const account = status.account
  const blocker = status.rotationBlockedReason
  const rotationUnconfirmed = blocker === 'rotation-not-confirmed'
  const disabledReason =
    blocker === null || rotationUnconfirmed
      ? undefined
      : localAdminRotationBlockText[blocker]
  return (
    <>
      {account === null ? (
        <p>
          No managed administrator was created for this enrolment. Either its
          ADE profile has no managed administrator policy, or the Mac was set up
          before it enrolled.
        </p>
      ) : (
        <AccessDetails
          rows={[
            [
              'Managed administrator',
              <>
                <code>{account.adminShortName}</code>
                {account.adminFullName === null
                  ? null
                  : ` (${account.adminFullName})`}
                {account.adminHidden
                  ? ', hidden from the login window and Users & Groups'
                  : ', visible'}
              </>,
            ],
            [
              'Setup Assistant user',
              account.primaryAccount === 'standard'
                ? 'Standard account'
                : 'Administrator account',
            ],
            [
              'Rotation',
              status.rotationDueAt === null ? (
                'No current password'
              ) : (
                <>
                  {status.rotationDue ? <Badge tone="warn">Due</Badge> : null}{' '}
                  Due{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: status.rotationDueAt }}
                  />
                  . BrewMDM queues rotation when due.
                </>
              ),
            ],
          ]}
        />
      )}
      <h3>Password versions</h3>
      {status.credentials.length === 0 ? (
        <p>No managed administrator password is held for this Mac.</p>
      ) : (
        <ul className="m-0 flex list-none flex-col gap-4 p-0">
          {status.credentials.map((credential) => (
            <li key={credential.credentialId}>
              <AccessDetails
                rows={[
                  [
                    'Version',
                    <>
                      <code>{shortId(credential.credentialId)}</code> ·{' '}
                      {operationLabels[credential.operation]}
                    </>,
                  ],
                  [
                    'State',
                    <>
                      <Badge
                        tone={localAdminVersionPresentation(credential).tone}
                      >
                        {localAdminVersionPresentation(credential).label}
                      </Badge>{' '}
                      {localAdminVersionPresentation(credential).description}
                    </>,
                  ],
                  [
                    'Requested',
                    <Timestamp
                      key="requested"
                      value={{ kind: 'rfc3339', value: credential.requestedAt }}
                    />,
                  ],
                ]}
              />
              {canUsePasswords && credential.revealable ? (
                <Button
                  variant="secondary"
                  disabled={busy}
                  onClick={() => onReveal(credential)}
                >
                  Reveal password
                  <span className="sr-only">
                    {' '}
                    for version {shortId(credential.credentialId)}
                  </span>
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      <div className={accessActionsClassName}>
        <Button variant="secondary" onClick={onRefresh}>
          Refresh managed administrator
        </Button>
        {canUsePasswords ? (
          <Button
            variant="secondary"
            disabled={busy || disabledReason !== undefined}
            disabledReason={disabledReason}
            onClick={onRotate}
          >
            Rotate password
          </Button>
        ) : null}
      </div>
      {blocker === null ? null : (
        <p
          className={accessCopyClassName}
          role={rotationUnconfirmed ? 'status' : undefined}
        >
          {localAdminRotationBlockText[blocker]}
        </p>
      )}
      {canUsePasswords ? null : (
        <p className={accessCopyClassName}>
          Only Owners and Admins can rotate or reveal the managed administrator
          password.
        </p>
      )}
    </>
  )
}

type RevealStage =
  | { readonly kind: 'choose' }
  | { readonly kind: 'working' }
  | { readonly kind: 'refused'; readonly message: string }
  | { readonly kind: 'revealed'; readonly reveal: MDMLocalAdminReveal }

// The password lives only in this dialog's state while it is open.
function LocalAdminRevealDialog({
  enrolmentId,
  deviceName,
  credential,
  api,
  onClose,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly credential: MDMLocalAdminCredential
  readonly api: LocalAdminApi
  readonly onClose: () => void
}) {
  const [reason, setReason] = useState<MDMSecretRevealReasonCode | ''>('')
  const [stage, setStage] = useState<RevealStage>({ kind: 'choose' })
  const fieldId = useId()
  const active = useRef(true)
  useEffect(() => {
    active.current = true
    return () => {
      active.current = false
    }
  }, [])
  const close = () => {
    if (stage.kind === 'working') return
    onClose()
  }
  const reveal = async () => {
    if (reason === '' || stage.kind === 'working') return
    setStage({ kind: 'working' })
    try {
      const revealed = await api.revealMDMLocalAdminPassword(
        enrolmentId,
        credential.credentialId,
        reason,
      )
      if (active.current) setStage({ kind: 'revealed', reveal: revealed })
    } catch (error) {
      if (active.current)
        setStage({ kind: 'refused', message: refusal(error, 'reveal') })
    }
  }
  return (
    <Dialog
      dirty={stage.kind !== 'revealed' && reason !== ''}
      open
      title={`Reveal the managed administrator password for ${deviceName}?`}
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
          <p>
            Account <code>{stage.reveal.adminShortName}</code>. Password, shown
            once; closing this dialog clears it.
          </p>
          <p>
            <code data-testid="local-admin-password">
              {stage.reveal.password}
            </code>
          </p>
          <RevealedPasswordVersion
            version={shortId(stage.reveal.credentialId)}
            state={stage.reveal.state}
            label={localAdminVersionPresentation(stage.reveal).label}
          />
        </>
      ) : (
        <>
          <p>
            Each reveal needs a reason and is recorded in the audit log. If
            asked, confirm your sign-in without leaving this page. Version{' '}
            {shortId(credential.credentialId)} (
            {localAdminVersionPresentation(credential).label.toLowerCase()}).
          </p>
          <AccessField id={`${fieldId}-reason`} label="Reason">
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
          {stage.kind === 'refused' ? (
            <p role="alert">{stage.message}</p>
          ) : null}
        </>
      )}
    </Dialog>
  )
}
