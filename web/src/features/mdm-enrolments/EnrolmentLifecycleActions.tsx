import { useEffect, useRef, useState, type ReactNode } from 'react'
import {
  OwnerApiError,
  type MDMFleetEnrolment,
  type MDMRemoveManagementState,
  type OwnerApiClient,
} from '../../admin-api'
import { useCapability } from '../../auth/CapabilityContext'
import {
  Button,
  ConfirmWithBlastRadius,
  Panel,
  Timestamp,
} from '../../components'
import { consoleAPIErrorIsStepUp } from '../../lib/console-api-error'
import {
  enrolmentLifecycleAvailability,
  enrolmentLifecycleRefusal,
  enrolmentReleaseSuccess,
  enrolmentRetirementSuccess,
  type EnrolmentLifecycleAction,
} from './enrolment-lifecycle'
import { MDMCommandReceiptLink } from './MDMCommandHistory'

type LifecycleApi = Pick<
  OwnerApiClient,
  | 'requestMDMRemoveManagement'
  | 'releaseMDMEnrolmentChannel'
  | 'retireMDMEnrolment'
>
type Action = EnrolmentLifecycleAction | 'remove-management'

const removalOutcome = {
  queued:
    'Removal is queued in the server and stays pending until the device checks in or the command expires.',
  sent: 'The server sent the removal command. Device check-out is not confirmed.',
  'awaiting-check-out':
    'The device acknowledged the removal command. Device check-out is not confirmed.',
  'checked-out':
    'Device check-out confirmed. The device can enrol again without a separate release.',
  released:
    'Released on the server. This does not confirm that the device removed its profile.',
  unconfirmed:
    'This request is no longer pending. Device check-out was not confirmed.',
} as const satisfies Record<
  Exclude<MDMRemoveManagementState['status'], 'not-requested'>,
  string
>

function removalFailure(error: unknown): string {
  if (error instanceof OwnerApiError) {
    if (error.failure !== null && consoleAPIErrorIsStepUp(error.failure))
      return 'Removal was not queued. Confirm your sign-in when asked, then try again.'
    if (error.status === 401 || error.status === 403)
      return 'This session is not authorised to remove management.'
    if (error.status === 409)
      return 'Removal was not queued. Check the refreshed enrolment for eligibility or a pending request.'
  }
  return 'The outcome is unknown. Refresh the enrolment before trying again. A retry here uses the same request.'
}

const confirmations = {
  'remove-management': {
    trigger: 'Remove management',
    title: (device: string) => `Remove management from ${device}?`,
    actionLabel: 'Queue removal',
    blastRadius:
      'This device only. Removing its enrolment profile can also remove managed settings and apps. It does not erase the device.',
    impact: {
      kind: 'irreversible',
      description:
        'The request waits for the device to check in. Once the device checks out, it can enrol again from a new profile without a separate release.',
      notUndone: 'After removal, management resumes only by enrolling again.',
    },
  },
  release: {
    trigger: 'Release for re-enrolment',
    title: (device: string) => `Release ${device} for re-enrolment?`,
    actionLabel: 'Release channel',
    blastRadius:
      'This device channel only: the device enrolment and every user enrolment on the same channel that is not already checked out. No other device is affected.',
    impact: {
      kind: 'irreversible',
      description:
        'Release checks out and disables the channel on the server so it can enrol again. If the device can still connect, use Remove management instead to remove its installed enrolment profile.',
      notUndone:
        'The console cannot reverse a release. Management resumes only when the device enrols again from a freshly issued profile. Nothing is sent to the device, so anything already installed on it stays there.',
    },
  },
  retire: {
    trigger: 'Retire',
    title: (device: string) => `Retire ${device}?`,
    actionLabel: 'Retire enrolment',
    blastRadius:
      'This device channel only: the device enrolment and every user enrolment on it, with their enrolment identities. No other device is affected.',
    impact: {
      kind: 'irreversible',
      description:
        'The enrolment identities are permanently denied and pending commands are parked. The device can come back only by enrolling again from a freshly issued profile, and then reappears on this record. Use Remove management instead to remove the installed enrolment profile first.',
      notUndone:
        'There is no restore. Nothing is sent to the device (no unenrol command, push wake-up or agent retirement), so installed profiles and keys may remain on it. Reads already authorised and commands already sent are not cancelled.',
    },
  },
} as const satisfies Record<
  Action,
  {
    readonly trigger: string
    readonly title: (device: string) => string
    readonly actionLabel: string
    readonly blastRadius: string
    readonly impact: {
      readonly kind: 'irreversible'
      readonly description: string
      readonly notUndone: string
    }
  }
>

export interface EnrolmentLifecycleActionsProps {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly state: MDMFleetEnrolment['state']
  readonly ade?: boolean
  readonly serialNumber?: string | null | undefined
  readonly retirementOnly?: boolean
  readonly portal?: boolean
  readonly onConfirmationOpenChange?: (open: boolean) => void
  readonly removeManagement?: MDMRemoveManagementState | undefined
  readonly api: LifecycleApi
  readonly busy: boolean
  readonly setBusy: (busy: boolean) => void
  readonly notice: ReactNode
  readonly reviewVisit?: string
  readonly settledRequestKeys?: ReadonlySet<string>
  readonly onReviewHandled?: () => void
  readonly onCompleted: (
    enrolmentId: string,
    message: ReactNode,
    requestKey: string,
  ) => void
  readonly onRefused: (enrolmentId: string) => void
}

// Releasing and retiring require Owner or Admin; the server decides. The console
// offers them only with the identity-management capability.
export function EnrolmentLifecycleActions({
  enrolmentId,
  deviceName,
  state,
  ade,
  serialNumber,
  retirementOnly = false,
  portal = false,
  onConfirmationOpenChange,
  removeManagement,
  api,
  busy,
  setBusy,
  notice,
  reviewVisit,
  settledRequestKeys,
  onReviewHandled,
  onCompleted,
  onRefused,
}: EnrolmentLifecycleActionsProps) {
  const allowed = useCapability('identity.manage')
  const [selection, setSelection] = useState<{
    action: Action
    key: string
  } | null>(null)
  const selected =
    selection !== null && !settledRequestKeys?.has(selection.key)
      ? selection.action
      : null
  const [failure, setFailure] = useState('')
  const [resultFocus, setResultFocus] = useState(0)
  const inFlight = useRef(false)
  const noticeRef = useRef<HTMLParagraphElement>(null)
  // A success closes the dialog, which returns focus to the trigger, and the
  // refreshed state then disables that trigger. Focus moves on to the result
  // notice instead, which stays on the page and is announced. This runs after
  // the dialog's own focus return, which happens in the same commit.
  useEffect(() => {
    if (resultFocus > 0) noticeRef.current?.focus()
  }, [resultFocus])
  const confirming = selected !== null
  useEffect(() => {
    onConfirmationOpenChange?.(confirming)
    return () => onConfirmationOpenChange?.(false)
  }, [confirming, onConfirmationOpenChange])

  const availability = (action: Action) => {
    if (action === 'remove-management')
      return {
        available: removeManagement?.reason === null,
        reason: removeManagement?.reason,
      }
    if (!allowed) return { available: false, reason: null }
    if (
      action === 'release' &&
      state === 'active' &&
      (ade === true || removeManagement?.releaseUsable === false)
    )
      return {
        available: false,
        reason:
          'An Automated Device Enrolment channel cannot be released here.',
      }
    return enrolmentLifecycleAvailability(action, state)
  }
  const close = () => {
    if (inFlight.current) return
    setSelection(null)
    setFailure('')
  }
  const open = (action: Action) => {
    if (busy || !availability(action).available) return
    setFailure('')
    setSelection({ action, key: crypto.randomUUID() })
  }
  const reviewed = useRef<string | undefined>(undefined)
  useEffect(() => {
    if (!reviewVisit || reviewed.current === reviewVisit) return
    reviewed.current = reviewVisit
    onReviewHandled?.()
    open('retire')
  })
  if (!allowed && removeManagement === undefined) return null
  const confirm = async () => {
    if (
      selected === null ||
      selection === null ||
      busy ||
      inFlight.current ||
      !availability(selected).available
    )
      return
    const action = selected
    const requestKey = selection.key
    inFlight.current = true
    setBusy(true)
    setFailure('')
    try {
      let message: ReactNode
      if (action === 'remove-management') {
        const commandUuid = await api.requestMDMRemoveManagement(
          enrolmentId,
          requestKey,
        )
        message = (
          <>
            Removal request accepted. Use Refresh enrolment to check the device
            outcome.{' '}
            <MDMCommandReceiptLink
              enrolmentId={enrolmentId}
              commandUuid={commandUuid}
            />
          </>
        )
      } else if (action === 'release') {
        message = enrolmentReleaseSuccess(
          await api.releaseMDMEnrolmentChannel(enrolmentId, requestKey),
        )
      } else {
        message = enrolmentRetirementSuccess(
          await api.retireMDMEnrolment(enrolmentId, requestKey),
        )
      }
      setSelection(null)
      setResultFocus((count) => count + 1)
      onCompleted(enrolmentId, message, requestKey)
    } catch (error) {
      setFailure(
        action === 'remove-management'
          ? removalFailure(error)
          : enrolmentLifecycleRefusal(action, error),
      )
      onRefused(enrolmentId)
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  const dialog = selected === null ? null : confirmations[selected]
  const selectedAvailability = selected === null ? null : availability(selected)
  const actions: Action[] = []
  if (retirementOnly) {
    if (allowed) actions.push('retire')
  } else {
    if (removeManagement !== undefined) actions.push('remove-management')
    if (allowed) actions.push('release', 'retire')
  }
  const objectName = `${deviceName} enrolment ${enrolmentId}`
  return (
    <Panel>
      <section
        aria-label={
          retirementOnly ? 'MDM retirement' : 'Re-enrolment and retirement'
        }
      >
        <h2>
          {retirementOnly ? 'MDM retirement' : 'Re-enrolment and retirement'}
        </h2>
        <ul>
          {actions.map((action) => {
            const { available, reason } = availability(action)
            return (
              <li key={action}>
                <Button
                  variant={action === 'release' ? 'secondary' : 'destructive'}
                  disabled={busy || !available}
                  disabledReason={reason ?? undefined}
                  onClick={() => open(action)}
                >
                  {confirmations[action].trigger}
                </Button>
              </li>
            )
          })}
        </ul>
        {removeManagement !== undefined &&
          removeManagement.status !== 'not-requested' && (
            <p>
              {removalOutcome[removeManagement.status]}{' '}
              {removeManagement.observedAt === null ? null : (
                <Timestamp
                  value={{
                    kind: 'rfc3339',
                    value: removeManagement.observedAt,
                  }}
                />
              )}
              {removeManagement.releaseUsable &&
                (allowed
                  ? ' If the device cannot connect, use Release for re-enrolment to release it on the server only.'
                  : ' If the device cannot connect, ask an Owner or Admin to use Release for re-enrolment.')}
            </p>
          )}
        {notice !== undefined && (!retirementOnly || notice) ? (
          <p role="status" ref={noticeRef} tabIndex={-1}>
            {notice}
          </p>
        ) : null}
        <ConfirmWithBlastRadius
          open={selected !== null}
          portal={portal}
          title={dialog === null ? '' : dialog.title(deviceName)}
          actionLabel={dialog === null ? '' : dialog.actionLabel}
          object={{ kind: 'MDM enrolment', name: objectName }}
          blastRadius={dialog === null ? '' : dialog.blastRadius}
          impact={
            dialog === null
              ? { kind: 'fleet-change', description: '' }
              : dialog.impact
          }
          busy={busy}
          confirmDisabled={
            selected !== null && selectedAvailability?.available === false
          }
          onCancel={close}
          onConfirm={() => void confirm()}
        >
          <p>
            {selected === 'remove-management'
              ? 'This needs a recent confirmation of your sign-in and is recorded in the audit log.'
              : 'This needs a current Owner or Admin session and is recorded in the audit log.'}
          </p>
          {selected === 'remove-management' && serialNumber ? (
            <p>Enrolled serial: {serialNumber}</p>
          ) : null}
          {selectedAvailability?.reason == null ? null : (
            <p>{selectedAvailability.reason}</p>
          )}
          {failure === '' ? null : <p role="alert">{failure}</p>}
        </ConfirmWithBlastRadius>
      </section>
    </Panel>
  )
}
