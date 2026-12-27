import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Button } from '@m7kni/ui'
import { ConsoleAPIError } from '../../lib/console-api-error'
import type { AccessApiClient, AdmissionPolicy } from './access-api'
import {
  AccessDetails,
  AccessMessage,
  AccessSection,
  accessActionsClassName,
  accessCopyClassName,
} from './access-presentation'

type AdmissionState = 'idle' | 'submitting' | 'succeeded' | 'failed'

export function admissionErrorMessage(error: unknown): string {
  if (error instanceof ConsoleAPIError && error.cause.kind === 'http-status') {
    if (error.cause.status === 409)
      return 'The setting changed since this page was read. The current setting is shown; review it and try again.'
    if (error.cause.status === 403)
      return 'This session is not permitted to change this setting. Only an Owner or Admin who has recently confirmed their identity can.'
    if (error.cause.status === 400)
      return 'Just-in-time access cannot be enabled without confirming the provider-side assignment restriction.'
  }
  return 'The console could not change this setting. No change was confirmed.'
}

/**
 * Just-in-time access is off by default: a person needs an assignment in
 * Access or through SCIM. An Owner may allow it when the identity provider itself restricts
 * who is assigned this application, which BrewMDM cannot inspect, so the Owner
 * confirms it. A person admitted this way is an Auditor.
 */
export function AdmissionForm({
  policy,
  canMutate,
  state,
  message,
  onSubmit,
}: {
  readonly policy: AdmissionPolicy
  readonly canMutate: boolean
  readonly state: AdmissionState
  readonly message: string | null
  readonly onSubmit: (jitEnabled: boolean, confirmed: boolean) => void
}) {
  const [jitEnabled, setJitEnabled] = useState(policy.jitEnabled)
  const [confirmed, setConfirmed] = useState(false)
  // A newly read policy replaces an unsent draft.
  const [shown, setShown] = useState(policy)
  if (shown !== policy) {
    setShown(policy)
    setJitEnabled(policy.jitEnabled)
    setConfirmed(false)
  }
  const unchanged = jitEnabled === policy.jitEnabled
  const needsConfirmation = jitEnabled && !confirmed
  return (
    <AccessSection eyebrow="Authentication" title="Who may sign in">
      <AccessDetails
        rows={[
          ['Just-in-time access', policy.jitEnabled ? 'On (Auditor)' : 'Off'],
          [
            'Revision',
            <span key="revision" className="font-mono text-sm tabular-nums">
              {policy.revision}
            </span>,
          ],
        ]}
      />
      <p className={accessCopyClassName}>
        Off by default: a person the identity provider vouches for needs an
        assignment in Access or through SCIM. Just-in-time access admits anyone
        else it vouches for as an Auditor.
      </p>
      {canMutate ? (
        <form
          className="flex flex-col gap-4"
          onSubmit={(event: FormEvent<HTMLFormElement>) => {
            event.preventDefault()
            if (state === 'submitting' || unchanged || needsConfirmation) return
            onSubmit(jitEnabled, confirmed)
          }}
        >
          <label className="flex items-center gap-2 text-sm text-ink">
            <input
              className="size-4 accent-[var(--color-bg-accent)]"
              checked={jitEnabled}
              disabled={state === 'submitting'}
              onChange={(event) => {
                setJitEnabled(event.target.checked)
                setConfirmed(false)
              }}
              type="checkbox"
            />{' '}
            Allow just-in-time access as Auditor
          </label>
          {jitEnabled ? (
            <label className="flex items-start gap-2 text-sm text-ink">
              <input
                className="mt-0.5 size-4 accent-[var(--color-bg-accent)]"
                checked={confirmed}
                disabled={state === 'submitting'}
                onChange={(event) => setConfirmed(event.target.checked)}
                type="checkbox"
              />
              <span>
                I confirm the identity provider already restricts which people
                are assigned this application. BrewMDM cannot check this.
              </span>
            </label>
          ) : null}
          <div className={accessActionsClassName}>
            <Button
              busy={state === 'submitting'}
              disabled={unchanged || needsConfirmation}
              type="submit"
            >
              {state === 'submitting' ? 'Saving…' : 'Save setting'}
            </Button>
          </div>
        </form>
      ) : (
        <p className={accessCopyClassName}>
          Only an Owner or Admin can change this setting.
        </p>
      )}
      {message === null ? null : (
        <AccessMessage failed={state === 'failed'}>{message}</AccessMessage>
      )}
    </AccessSection>
  )
}

/** Reads and changes the policy under its revision precondition. */
export function AdmissionPanel({
  canMutate,
  api,
}: {
  readonly canMutate: boolean
  readonly api: Pick<AccessApiClient, 'getAdmission' | 'setAdmission'>
}) {
  // undefined: not read yet. null: the policy cannot be read here.
  const [policy, setPolicy] = useState<AdmissionPolicy | null | undefined>(
    undefined,
  )
  const [state, setState] = useState<AdmissionState>('idle')
  const [message, setMessage] = useState<string | null>(null)
  const read = useCallback(async () => {
    try {
      setPolicy(await api.getAdmission())
      return true
    } catch {
      setPolicy(null)
      return false
    }
  }, [api])
  useEffect(() => {
    let current = true
    api
      .getAdmission()
      .then((next) => {
        if (current) setPolicy(next)
      })
      .catch(() => {
        if (current) setPolicy(null)
      })
    return () => {
      current = false
    }
  }, [api])

  if (policy === undefined)
    return (
      <AccessSection eyebrow="Authentication" title="Who may sign in">
        <p className={accessCopyClassName} role="status">
          Reading the sign-in admission setting…
        </p>
      </AccessSection>
    )
  if (policy === null)
    return (
      <AccessSection eyebrow="Authentication" title="Who may sign in">
        <p className={accessCopyClassName}>
          The sign-in admission setting is not available.
        </p>
      </AccessSection>
    )
  return (
    <AdmissionForm
      policy={policy}
      canMutate={canMutate}
      state={state}
      message={message}
      onSubmit={(jitEnabled, confirmed) => {
        setState('submitting')
        setMessage(null)
        void api
          .setAdmission({
            jitEnabled,
            expectedRevision: policy.revision,
            providerAssignmentRestricted: jitEnabled && confirmed,
          })
          .then((next) => {
            setPolicy(next)
            setState('succeeded')
            setMessage('Sign-in admission setting saved and audited.')
          })
          .catch(async (error: unknown) => {
            setState('failed')
            setMessage(admissionErrorMessage(error))
            if (
              error instanceof ConsoleAPIError &&
              error.cause.kind === 'http-status' &&
              error.cause.status === 409
            )
              await read()
          })
      }}
    />
  )
}
