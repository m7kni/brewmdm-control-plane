import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import {
  OwnerApiError,
  mdmSecretRevealReasonCodes,
  type MDMFileVaultAgentRevealApproval,
  type MDMFileVaultAgentRevealReview,
  type MDMSecretRevealReasonCode,
  type OwnerApiClient,
} from '../../admin-api'
import { Button, Dialog, FactList, Timestamp } from '../../components'
import {
  secretRevealSessionLive,
  subscribeSecretRevealInvalidation,
} from '../../lib/secret-reveal-gate'
import { stepUpRequiredCode } from '../../lib/step-up'
import {
  createAPITokenApiClient,
  type APIToken,
} from '../api-tokens/api-tokens-api'
import { reasonLabels } from './secret-reveal-reasons'

export type FileVaultApprovalApi = Pick<
  OwnerApiClient,
  'reviewFileVaultAgentReveal' | 'approveFileVaultAgentReveal'
>

const tokens = createAPITokenApiClient()
const expired =
  'This approval or review has expired. Close this dialog and start a new review.'
const changed =
  'The review is no longer valid for this Mac or credential. Start a new review.'

type Stage =
  | { readonly kind: 'choose' }
  | { readonly kind: 'review'; readonly data: MDMFileVaultAgentRevealReview }
  | {
      readonly kind: 'approved'
      readonly data: MDMFileVaultAgentRevealApproval
      readonly credentialName: string
    }
  | { readonly kind: 'ended'; readonly message: string }

function usableCredential(token: APIToken, ownerId: string) {
  return (
    token.createdByUserId === ownerId &&
    token.revokedAt === null &&
    Date.parse(token.expiresAt) > Date.now() &&
    token.scopes !== undefined &&
    token.scopes.includes('agent:operations') &&
    token.scopes.includes('agent:device-secrets')
  )
}

function recordedAt(value: string) {
  return <Timestamp value={{ kind: 'rfc3339', value }} />
}

export function FileVaultAgentApproval({
  enrolmentId,
  deviceChannelId,
  deviceName,
  ownerId,
  api,
}: {
  readonly enrolmentId: string
  readonly deviceChannelId: string
  readonly deviceName: string
  readonly ownerId: string
  readonly api: FileVaultApprovalApi
}) {
  const [open, setOpen] = useState(false)
  const close = useCallback(() => setOpen(false), [])
  return (
    <>
      <Button variant="secondary" onClick={() => setOpen(true)}>
        Approve one agent reveal
      </Button>
      {open && (
        <ApprovalDialog
          enrolmentId={enrolmentId}
          deviceChannelId={deviceChannelId}
          deviceName={deviceName}
          ownerId={ownerId}
          api={api}
          onClose={close}
        />
      )}
    </>
  )
}

function ApprovalDialog({
  enrolmentId,
  deviceChannelId,
  deviceName,
  ownerId,
  api,
  onClose,
}: {
  readonly enrolmentId: string
  readonly deviceChannelId: string
  readonly deviceName: string
  readonly ownerId: string
  readonly api: FileVaultApprovalApi
  readonly onClose: () => void
}) {
  const [credentials, setCredentials] = useState<readonly APIToken[] | null>(
    null,
  )
  const [credentialId, setCredentialId] = useState('')
  const [reason, setReason] = useState<MDMSecretRevealReasonCode | ''>('')
  const [stage, setStage] = useState<Stage>({ kind: 'choose' })
  const [working, setWorking] = useState(false)
  const [notice, setNotice] = useState('')
  const credentialInput = useId()
  const reasonInput = useId()
  const pending = useRef<AbortController | null>(null)
  const cancelRequest = useCallback(() => {
    const controller = pending.current
    pending.current = null
    controller?.abort()
  }, [])
  const close = useCallback(() => {
    cancelRequest()
    onClose()
  }, [cancelRequest, onClose])

  useEffect(() => {
    let mounted = true
    void tokens
      .list()
      .then((items) => {
        if (mounted)
          setCredentials(
            items.filter((item) => usableCredential(item, ownerId)),
          )
      })
      .catch(() => {
        if (mounted)
          setStage({
            kind: 'ended',
            message:
              'Agent credentials could not be loaded. Close this dialog and try again.',
          })
      })
    const hide = () => flushSync(close)
    const unsubscribe = subscribeSecretRevealInvalidation(hide)
    window.addEventListener('pagehide', hide)
    return () => {
      mounted = false
      cancelRequest()
      unsubscribe()
      window.removeEventListener('pagehide', hide)
    }
  }, [cancelRequest, close, ownerId])

  const expiresAt =
    stage.kind === 'review' || stage.kind === 'approved'
      ? stage.data.expiresAt
      : null
  const end = useCallback(
    (message: string) => {
      cancelRequest()
      setNotice('')
      setWorking(false)
      setStage({ kind: 'ended', message })
    },
    [cancelRequest],
  )
  useEffect(() => {
    if (expiresAt === null) return
    const timer = setTimeout(
      () => end(expired),
      Math.max(0, Date.parse(expiresAt) - Date.now()),
    )
    return () => clearTimeout(timer)
  }, [end, expiresAt])

  const submit = async () => {
    if (pending.current !== null) return
    if (!secretRevealSessionLive()) {
      close()
      return
    }
    if (stage.kind !== 'choose' && stage.kind !== 'review') return
    if (
      stage.kind === 'choose' &&
      (reason === '' ||
        !credentials?.some(
          (token) =>
            token.id === credentialId && usableCredential(token, ownerId),
        ))
    ) {
      end(changed)
      return
    }
    if (expiresAt !== null && Date.parse(expiresAt) <= Date.now()) {
      end(expired)
      return
    }
    const controller = new AbortController()
    pending.current = controller
    setWorking(true)
    setNotice('')
    const live = () =>
      pending.current === controller && secretRevealSessionLive()
    try {
      if (stage.kind === 'choose' && reason !== '') {
        const data = await api.reviewFileVaultAgentReveal(
          enrolmentId,
          credentialId,
          reason,
          controller.signal,
        )
        if (!live()) return
        if (data.deviceChannelId !== deviceChannelId) end(changed)
        else if (Date.parse(data.expiresAt) <= Date.now()) end(expired)
        else setStage({ kind: 'review', data })
      } else if (stage.kind === 'review') {
        const data = await api.approveFileVaultAgentReveal(
          enrolmentId,
          stage.data.reviewId,
          controller.signal,
        )
        if (!live()) return
        const deadline = Date.parse(stage.data.expiresAt)
        if (deadline <= Date.now()) end(expired)
        else if (Date.parse(data.expiresAt) !== deadline)
          end(
            'The approval outcome could not be confirmed. No reference was shown.',
          )
        else
          setStage({
            kind: 'approved',
            data,
            credentialName: stage.data.credentialName,
          })
      }
    } catch (error) {
      if (!live()) return
      const status = error instanceof OwnerApiError ? error.status : null
      const cause = error instanceof OwnerApiError ? error.failure?.cause : null
      if (
        status === 403 &&
        cause?.kind === 'http-status' &&
        cause.code === stepUpRequiredCode
      ) {
        setNotice(
          'Confirm your sign-in with your identity provider, then try again here.',
        )
      } else if (status === 403 || status === 409 || status === 410) {
        end(changed)
      } else {
        end(
          stage.kind === 'review'
            ? 'The approval outcome could not be confirmed. No reference was shown.'
            : 'The review could not be opened. Close this dialog and try again.',
        )
      }
    } finally {
      if (pending.current === controller) {
        pending.current = null
        setWorking(false)
      }
    }
  }

  const choosing =
    stage.kind === 'choose' && credentials !== null && credentials.length > 0
  return (
    <Dialog
      open
      title="Approve one agent reveal"
      onClose={close}
      actions={
        <>
          <Button variant="secondary" onClick={close}>
            Close
          </Button>
          {(choosing || stage.kind === 'review') && (
            <Button
              variant={choosing ? 'primary' : 'destructive'}
              disabled={
                working || (choosing && (credentialId === '' || reason === ''))
              }
              loading={working}
              onClick={() => void submit()}
            >
              {choosing ? 'Review approval' : 'Approve reveal'}
            </Button>
          )}
        </>
      }
    >
      {stage.kind === 'choose' && (
        <>
          <p>
            Choose an agent credential to review one reveal for this{' '}
            {deviceName}.
          </p>
          {credentials === null && (
            <p role="status">Loading agent credentials…</p>
          )}
          {credentials?.length === 0 && <p>No eligible agent credentials.</p>}
          {choosing && (
            <>
              <label htmlFor={credentialInput}>Agent credential</label>
              <NativeSelect
                id={credentialInput}
                disabled={working}
                value={credentialId}
                onChange={(event) => setCredentialId(event.target.value)}
              >
                <option value="">Choose a credential</option>
                {credentials.map((token) => (
                  <option key={token.id} value={token.id}>
                    {token.name}
                  </option>
                ))}
              </NativeSelect>
              <label htmlFor={reasonInput}>Reason</label>
              <NativeSelect
                id={reasonInput}
                disabled={working}
                value={reason}
                onChange={(event) =>
                  setReason(
                    event.target.value as MDMSecretRevealReasonCode | '',
                  )
                }
              >
                <option value="">Choose a reason</option>
                {mdmSecretRevealReasonCodes.map((code) => (
                  <option key={code} value={code}>
                    {reasonLabels[code]}
                  </option>
                ))}
              </NativeSelect>
            </>
          )}
        </>
      )}
      {stage.kind === 'review' && (
        <>
          <p>
            Confirm that this credential may reveal this Mac’s current recovery
            key once. This dialog will not reveal the key.
          </p>
          <FactList
            items={[
              { label: 'Device', value: deviceName },
              {
                label: 'Enrolment',
                value: <code>{stage.data.enrolmentId}</code>,
              },
              { label: 'Agent credential', value: stage.data.credentialName },
              {
                label: 'Credential ID',
                value: <code>{stage.data.credentialId}</code>,
              },
              {
                label: 'Recovery key generation',
                value: stage.data.prkGeneration,
              },
              { label: 'Escrowed', value: recordedAt(stage.data.escrowedAt) },
              {
                label: 'Last confirmed',
                value: recordedAt(stage.data.lastConfirmedAt),
              },
              { label: 'Reason', value: reasonLabels[stage.data.reasonCode] },
              { label: 'Expires', value: recordedAt(stage.data.expiresAt) },
            ]}
          />
        </>
      )}
      {stage.kind === 'approved' && (
        <>
          <p>
            Give this one-use reference to{' '}
            <strong>{stage.credentialName}</strong>. It is shown only here and
            is not a recovery key.
          </p>
          <p>
            <code data-testid="filevault-agent-approval-reference">
              {stage.data.approvalId}
            </code>
          </p>
          <p>Expires {recordedAt(stage.data.expiresAt)}</p>
        </>
      )}
      {stage.kind === 'ended' && <p role="alert">{stage.message}</p>}
      {notice !== '' && <p role="alert">{notice}</p>}
    </Dialog>
  )
}
