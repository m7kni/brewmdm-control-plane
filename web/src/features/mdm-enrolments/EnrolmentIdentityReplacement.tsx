import { useRef, useState } from 'react'
import {
  OwnerApiError,
  type MDMFleetEnrolmentDetail,
  type OwnerApiClient,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, ConfirmWithBlastRadius } from '../../components'
import { MDMCommandReceiptLink } from './MDMCommandHistory'

const appleReplacementGuide =
  'https://developer.apple.com/documentation/devicemanagement/deploying-device-management-enrollment-profiles'

type Choice = {
  readonly revision: string
  readonly key: string
  readonly sessionIdentity: object
  readonly uncertain: boolean
}

type Result = (
  | { kind: 'queued'; commandId: string }
  | { kind: 'stale' }
  | { kind: 'forbidden' }
) & { refreshFailed?: true }

export function EnrolmentIdentityReplacement({
  detail,
  deviceName,
  api,
  busy,
  setBusy,
  onRefresh,
}: {
  readonly detail: MDMFleetEnrolmentDetail
  readonly deviceName: string
  readonly api: Pick<OwnerApiClient, 'requestMDMACMEReplacement'>
  readonly busy: boolean
  readonly setBusy: (busy: boolean) => void
  readonly onRefresh: () => Promise<boolean>
}) {
  const { administrativeAuthority, hasCapability, sessionIdentity } =
    useCapabilities()
  const [choice, setChoice] = useState<Choice | null>(null)
  const [result, setResult] = useState<Result | null>(null)
  const [blockedDetail, setBlockedDetail] =
    useState<MDMFleetEnrolmentDetail | null>(null)
  const inFlight = useRef(false)
  const { enrolment } = detail
  if (
    !administrativeAuthority ||
    !hasCapability('identity.manage') ||
    enrolment.ade ||
    enrolment.enrolmentType !== 'device' ||
    detail.personallyOwned
  )
    return null

  // A renewal state such as "due" does not confer eligibility. Only the
  // revision in the current Owner read permits a new request.
  const revision =
    enrolment.state === 'active' && detail !== blockedDetail
      ? detail.identity?.acmeReplacementRevision
      : undefined
  const selected = choice?.sessionIdentity === sessionIdentity ? choice : null
  const confirm = async () => {
    if (
      selected === null ||
      selected.revision !== revision ||
      busy ||
      inFlight.current
    )
      return
    inFlight.current = true
    setBusy(true)
    try {
      let outcome: Result
      try {
        const commandId = await api.requestMDMACMEReplacement(
          enrolment.enrolmentId,
          selected.revision,
          selected.key,
        )
        outcome = { kind: 'queued', commandId }
      } catch (error) {
        if (error instanceof OwnerApiError && error.status === 409) {
          outcome = { kind: 'stale' }
        } else if (
          error instanceof OwnerApiError &&
          (error.status === 401 || error.status === 403)
        ) {
          outcome = { kind: 'forbidden' }
        } else {
          // A missing or unreadable receipt is not evidence of rejection.
          // Keep both the key and the revision for a deliberate retry.
          setChoice({ ...selected, uncertain: true })
          return
        }
      }
      setChoice(null)
      setBlockedDetail(detail)
      setResult(outcome)
      if (outcome.kind !== 'forbidden' && !(await onRefresh()))
        setResult({ ...outcome, refreshFailed: true })
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  return (
    <>
      {revision === undefined ? null : (
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() => {
            setResult(null)
            setChoice({
              revision,
              key: crypto.randomUUID(),
              sessionIdentity,
              uncertain: false,
            })
          }}
        >
          Replace with ACME
        </Button>
      )}
      {result === null ? null : (
        <p role={result.kind === 'queued' ? 'status' : 'alert'}>
          {result.kind === 'queued' ? (
            <>
              ACME replacement queued. The new identity is not confirmed.{' '}
              <MDMCommandReceiptLink
                enrolmentId={enrolment.enrolmentId}
                commandUuid={result.commandId}
              />
            </>
          ) : result.kind === 'stale' ? (
            'ACME replacement was not queued. Eligibility or the identity changed. Review the enrolment before trying again.'
          ) : (
            'This session is not authorised to request ACME replacement.'
          )}
          {result.refreshFailed &&
            ' Could not refresh the enrolment. Use Refresh enrolment to check its state.'}
        </p>
      )}
      <ConfirmWithBlastRadius
        open={selected !== null}
        title="Replace enrolment identity with ACME?"
        actionLabel={
          selected?.uncertain ? 'Retry same request' : 'Queue ACME replacement'
        }
        object={{
          kind: 'MDM enrolment',
          name: `${deviceName} enrolment ${enrolment.enrolmentId}`,
        }}
        blastRadius="This enrolled device only."
        impact={{
          kind: 'fleet-change',
          description:
            'The replacement keeps the existing profile identifier and does not unenrol the device. The device must check in to receive it. Queuing does not confirm that it has switched identities.',
        }}
        busy={busy}
        confirmDisabled={
          selected?.revision !== revision || revision === undefined
        }
        onCancel={() => setChoice(null)}
        onConfirm={() => void confirm()}
      >
        <p>
          See{' '}
          <a href={appleReplacementGuide} target="_blank" rel="noreferrer">
            Apple’s rules for replacing an OTA enrolment profile
          </a>
          .
        </p>
        {selected?.revision !== revision ? (
          <p role="alert">
            The identity or eligibility has changed. Close this confirmation and
            review the enrolment.
          </p>
        ) : selected?.uncertain ? (
          <p role="alert">
            The outcome is unknown. Retrying this confirmation uses the same
            request. To check the enrolment first, close this confirmation and
            refresh.
          </p>
        ) : null}
      </ConfirmWithBlastRadius>
    </>
  )
}
