import { useEffect, useRef, useState } from 'react'
import { Button, Field, Panel } from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  assignBaselineDeclaration,
  saveBaselineDeclaration,
} from './mdm-profiles-api'
import {
  baselineDescriptors,
  baselineErrors,
  baselineTitles,
  type BaselineKind,
  type BaselinePayload,
} from './baseline-form'
import { BaselineFields } from './BaselineFields'
import { SettingOverlapNotice } from '../mdm-configuration/SettingOverlapNotice'
import { useUnsavedChanges } from '../../components/unsaved-changes'

interface Props {
  readonly kind: BaselineKind
  readonly enrolmentId: string
  readonly disabled: boolean
  readonly onBusyChange: (busy: boolean) => void
  readonly onError: (message: string) => void
}
// Keyed by enrollment/kind by the page. Descriptors are generated from the same
// immutable Apple revision as the server; target qualification stays server-owned.
export function BaselineDeclarationEditor({
  kind,
  enrolmentId,
  disabled,
  onBusyChange,
  onError,
}: Props) {
  const descriptor = baselineDescriptors[kind]
  const title = baselineTitles[kind]
  const [payload, setPayload] = useState<BaselinePayload>({})
  const [identifier, setIdentifier] = useState('')
  const [savedId, setSavedId] = useState('')
  const [dirty, setDirty] = useState(true)
  // A new or copied policy starts unsaved; only typed input is lost by leaving.
  const [edited, setEdited] = useState(false)
  useUnsavedChanges(edited && dirty)
  const [assignmentTarget, setAssignmentTarget] = useState('')
  const [message, setMessage] = useState('')
  // The payload and device just assigned, read back for overlapping settings.
  const [assigned, setAssigned] = useState<{
    readonly identifier: string
    readonly enrolmentId: string
  } | null>(null)
  useUnsavedChanges(
    assignmentTarget.trim() !== '' &&
      assignmentTarget.trim() !== assigned?.enrolmentId,
  )
  const [busy, setBusy] = useState(false)
  const live = useRef(true)
  const inFlight = useRef(false)
  const saveReceipt = useRef<{ fingerprint: string; key: string } | null>(null)
  const assignmentReceipt = useRef<{ fingerprint: string; key: string } | null>(
    null,
  )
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
  const errors = baselineErrors(kind, payload)
  const locked = disabled || busy
  const submit = async (assign: boolean) => {
    if (
      disabled ||
      inFlight.current ||
      (assign
        ? !savedId || !assignmentTarget.trim()
        : !enrolmentId || !identifier.trim() || errors.length > 0 || !dirty)
    )
      return
    inFlight.current = true
    setBusy(true)
    callback.current(true)
    onError('')
    setMessage('')
    setAssigned(null)
    const input = {
      kind,
      enrolmentId,
      identifier: identifier.trim(),
      payload,
      ...(savedId ? { declarationId: savedId } : {}),
    }
    const receipt = assign ? assignmentReceipt : saveReceipt
    const fingerprint = JSON.stringify(
      assign ? { savedId, assignmentTarget: assignmentTarget.trim() } : input,
    )
    if (receipt.current?.fingerprint !== fingerprint)
      receipt.current = { fingerprint, key: crypto.randomUUID() }
    try {
      if (assign)
        await assignBaselineDeclaration(
          savedId,
          assignmentTarget.trim(),
          receipt.current.key,
        )
      else {
        const result = await saveBaselineDeclaration(input, receipt.current.key)
        if (!live.current) return
        setSavedId(result.declarationId)
        setDirty(false)
      }
      if (!live.current) return
      receipt.current = null
      setAssigned({
        identifier: input.identifier,
        enrolmentId: assign ? assignmentTarget.trim() : enrolmentId,
      })
      setMessage(
        assign
          ? 'Declaration assigned. Device effect remains pending.'
          : 'Declaration saved and assigned to the selected enrolment. Device effect remains pending.',
      )
    } catch (caught) {
      if (live.current)
        onError(
          caught instanceof ConsoleAPIError
            ? `The declaration could not be ${assign ? 'assigned' : 'saved'}. ${consoleAPIErrorMessage(caught)}`
            : 'The declaration request failed.',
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
  const deprecated = descriptor.deprecatedProfile?.support.find(
    (support) => support.OS === 'macOS',
  )
  return (
    <Panel>
      <h2>{title}</h2>
      <p>
        Apple schema revision: <code>{descriptor.appleRevision}</code>. macOS{' '}
        {rule?.Introduced}+; enrolment: {rule?.AllowedEnrollments?.join(', ')};
        scope: {rule?.AllowedScopes?.join(', ')}.
      </p>
      {deprecated?.Deprecated && (
        <p>
          The legacy passcode-policy profile (
          <code>{descriptor.deprecatedProfile?.payloadType}</code>) is
          deprecated from macOS {deprecated.Deprecated}. Use this passcode
          declaration instead.
        </p>
      )}
      <p>
        Save uses the existing declaration authoring API and assigns this
        configuration to the enrolment above. The server qualifies each target.
        Assignment is not device effect: declarative management and an
        activation referencing this configuration must already be arranged. This
        editor does not enable declarative management or create assets or
        activations.
      </p>
      {kind === 'extensible_sso' && (
        <p>
          This editor authors Apple schema settings, not provider compatibility
          or registration. Provider dictionaries and binary data are unavailable
          for authoring; saved values are retained unchanged. The restricted
          authentication mode is not offered and has no fallback. Provider
          identifiers and configuration must come from your provider; none are
          supplied by this editor.
        </p>
      )}
      {kind === 'background_tasks' && (
        <p>
          Asset references must identify existing asset declarations.
          Executables use a ZIP asset; launchd configurations use property-list
          assets with ContentType and Hash-SHA-256.
        </p>
      )}
      <Field
        id={`${kind}-identifier`}
        label={`${title} declaration identifier`}
        hint="A unique stable identifier for this configuration; no slash or control characters."
      >
        <input
          value={identifier}
          disabled={locked || Boolean(savedId)}
          onChange={(event) => {
            saveReceipt.current = null
            setIdentifier(event.target.value)
            setEdited(true)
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
          errors.length > 0
        }
        onClick={() => void submit(false)}
      >
        Save and assign {title.toLowerCase()}
      </Button>
      {savedId && (
        <>
          <p>
            Saved declaration ID: <code>{savedId}</code>. This session retains
            the authored payload and can save a new revision under the same
            identity; the existing API does not expose a document/history read
            route.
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
            Assign {title.toLowerCase()} to another enrolment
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
      {assigned !== null ? (
        <SettingOverlapNotice
          kind="declaration"
          identifier={assigned.identifier}
          enrolmentIds={[assigned.enrolmentId]}
        />
      ) : null}
    </Panel>
  )
}
