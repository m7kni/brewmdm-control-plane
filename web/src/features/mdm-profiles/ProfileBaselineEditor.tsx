import { useEffect, useRef, useState } from 'react'
import { Button, Field, Panel } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { profileAPIErrorMessage } from './profile-refusal'
import { saveProfileBaseline } from './mdm-profiles-api'
import { BaselineFields } from './BaselineFields'
import type { BaselinePayload } from './baseline-form'
import {
  profileBaselineDescriptor,
  profileBaselineErrors,
  profileBaselineTitles,
  type ProfileBaselineIdentity,
  type ProfileBaselineKind,
} from './profile-baseline-form'
import { useUnsavedChanges } from '../../components/unsaved-changes'

interface Props {
  readonly kind: ProfileBaselineKind
  readonly enrolmentId: string
  readonly disabled: boolean
  readonly onBusyChange: (busy: boolean) => void
  readonly onError: (message: string) => void
  readonly onSaved: () => Promise<void>
}
export function ProfileBaselineEditor({
  kind,
  enrolmentId,
  disabled,
  onBusyChange,
  onError,
  onSaved,
}: Props) {
  const descriptor = profileBaselineDescriptor(kind)
  const title = profileBaselineTitles[kind]
  const [payload, setPayload] = useState<BaselinePayload>({})
  const [identifier, setIdentifier] = useState('')
  const [displayName, setDisplayName] = useState(title)
  const [saved, setSaved] = useState<{
    payload: BaselinePayload
    identity: ProfileBaselineIdentity
  } | null>(null)
  const [dirty, setDirty] = useState(true)
  // A new or copied policy starts unsaved; only typed input is lost by leaving.
  const [edited, setEdited] = useState(false)
  useUnsavedChanges(edited && dirty)
  const [assignmentTarget, setAssignmentTarget] = useState('')
  const [assignedTarget, setAssignedTarget] = useState('')
  useUnsavedChanges(
    assignmentTarget.trim() !== '' &&
      assignmentTarget.trim() !== assignedTarget,
  )
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const identity = useRef<{ profileUuid: string; payloadUuid: string } | null>(
    null,
  )
  const saveReceipt = useRef<{ fingerprint: string; key: string } | null>(null)
  const assignmentReceipt = useRef<{ fingerprint: string; key: string } | null>(
    null,
  )
  const live = useRef(true)
  const inFlight = useRef(false)
  const callback = useRef(onBusyChange)
  useEffect(() => {
    callback.current = onBusyChange
  }, [onBusyChange])
  useEffect(() => {
    live.current = true
    return () => {
      live.current = false
      callback.current(false)
    }
  }, [])
  const errors = profileBaselineErrors(kind, payload)
  const locked = disabled || busy
  const submit = async (assign: boolean) => {
    if (
      disabled ||
      inFlight.current ||
      (assign
        ? !saved || !assignmentTarget.trim()
        : !enrolmentId ||
          !identifier.trim() ||
          !displayName.trim() ||
          !dirty ||
          errors.length > 0)
    )
      return
    identity.current ??= {
      profileUuid: crypto.randomUUID(),
      payloadUuid: crypto.randomUUID(),
    }
    const snapshot =
      assign && saved
        ? saved
        : {
            payload,
            identity: {
              ...identity.current,
              identifier: identifier.trim(),
              displayName: displayName.trim(),
            },
          }
    const input = {
      kind,
      enrolmentId: assign ? assignmentTarget.trim() : enrolmentId,
      ...snapshot,
    }
    const receipt = assign ? assignmentReceipt : saveReceipt
    const fingerprint = JSON.stringify(input)
    if (receipt.current?.fingerprint !== fingerprint)
      receipt.current = { fingerprint, key: crypto.randomUUID() }
    inFlight.current = true
    setBusy(true)
    callback.current(true)
    setMessage('')
    onError('')
    try {
      await saveProfileBaseline(input, receipt.current.key)
      if (!live.current) return
      receipt.current = null
      if (assign) setAssignedTarget(assignmentTarget.trim())
      else {
        setSaved(snapshot)
        setDirty(false)
      }
      setMessage(
        assign
          ? 'Last saved profile assigned. Device effect remains pending.'
          : 'Profile saved and assigned to the selected enrolment. Device effect remains pending.',
      )
      await onSaved()
    } catch (caught) {
      if (live.current)
        onError(
          caught instanceof ConsoleAPIError
            ? `The profile could not be ${assign ? 'assigned' : 'saved'}. ${profileAPIErrorMessage(caught)}`
            : caught instanceof Error &&
                caught.message ===
                  'Profile text contains unsupported XML characters.'
              ? 'The profile request failed. Check profile text for unsupported XML characters.'
              : 'The profile request failed. Check the server connection and retry.',
        )
    } finally {
      inFlight.current = false
      if (live.current) {
        setBusy(false)
        callback.current(false)
      }
    }
  }
  const rule = descriptor.support.find((support) => support.OS === 'macOS')
  return (
    <Panel>
      <h2>{title}</h2>
      <p>
        Apple schema revision: <code>{descriptor.appleRevision}</code>. macOS{' '}
        {rule?.Introduced}+; device channel:{' '}
        {rule?.DeviceChannel ? 'allowed' : 'unavailable'}; user channel:{' '}
        {rule?.UserChannel ? 'allowed' : 'unavailable'}; user enrolment:{' '}
        {rule?.UserEnrollmentMode || 'server-qualified'}.
      </p>
      <p>
        Save authors a system-scoped unsigned profile through the existing
        profile upload API and assigns it to the enrolment above. The server
        qualifies each target and owns delivery routing. Assignment is not
        device effect.
      </p>
      <Field
        id={`${kind}-profile-identifier`}
        label={`${title} profile identifier`}
        hint="A unique stable identifier. Retained for revisions in this editing session."
      >
        <input
          value={identifier}
          disabled={locked || Boolean(saved)}
          onChange={(event) => {
            saveReceipt.current = null
            setMessage('')
            setIdentifier(event.target.value)
            setEdited(true)
          }}
        />
      </Field>
      <Field id={`${kind}-display-name`} label={`${title} display name`}>
        <input
          value={displayName}
          disabled={locked}
          onChange={(event) => {
            saveReceipt.current = null
            setMessage('')
            setDirty(true)
            setEdited(true)
            setDisplayName(event.target.value)
          }}
        />
      </Field>
      <fieldset disabled={locked}>
        <legend>{title} payload</legend>
        <BaselineFields
          descriptor={descriptor}
          prefix={kind}
          payload={payload}
          disabled={locked}
          onChange={(next) => {
            saveReceipt.current = null
            setMessage('')
            setDirty(true)
            setEdited(true)
            setPayload(next)
          }}
        />
      </fieldset>
      {errors.length > 0 && (
        <ul aria-label={`${title} validation`}>
          {errors.map((error) => (
            <li key={error}>{error}</li>
          ))}
        </ul>
      )}
      <Button
        disabled={
          locked ||
          !dirty ||
          !enrolmentId ||
          !identifier.trim() ||
          !displayName.trim() ||
          errors.length > 0
        }
        onClick={() => void submit(false)}
      >
        Save and assign {title.toLowerCase()} profile
      </Button>
      {saved && (
        <>
          <p>
            This session retains the last saved profile and can author revisions
            under the same identity. Reopening an uploaded profile as an editor
            document is not supported by the existing API.
          </p>
          <Field
            id={`${kind}-assignment-target`}
            label={`${title} additional enrolment ID`}
          >
            <input
              disabled={locked}
              value={assignmentTarget}
              onChange={(event) => {
                assignmentReceipt.current = null
                setAssignmentTarget(event.target.value)
              }}
            />
          </Field>
          <Button
            variant="secondary"
            disabled={locked || !assignmentTarget.trim()}
            onClick={() => void submit(true)}
          >
            Assign last saved {title.toLowerCase()} profile to another enrolment
          </Button>
        </>
      )}
      <p
        role={message ? 'status' : undefined}
        aria-live="polite"
        aria-atomic="true"
      >
        {message}
      </p>
    </Panel>
  )
}
