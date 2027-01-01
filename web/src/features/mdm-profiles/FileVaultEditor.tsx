import { NativeSelect } from '@m7kni/ui'
import { useEffect, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import { Button, Field, Panel } from '../../components'
import { useUnsavedChanges } from '../../components/unsaved-changes'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { profileAPIErrorMessage } from './profile-refusal'
import { EditorRevisionDownloadButton } from './ProfileDownloadButton'
import {
  getFileVaultAnomalies,
  getFileVaultEditorDocument,
  resolveFileVaultAnomaly,
  type FileVaultAnomalies,
  getFileVaultEditorSchema,
  saveFileVaultEditor,
  setFileVaultRotationSchedule,
  fileVaultRotationIntervalBounds,
  type EditorCopy,
  type FileVaultEditorDocument,
  type FileVaultEditorPayload,
} from './mdm-profiles-api'

import { FileVaultFields } from './FileVaultFields'
import {
  fileVaultDefaults,
  fileVaultErrors,
  fileVaultPayload,
  fileVaultValues,
  type FileVaultEditorSchema,
  type FileVaultValues,
} from './filevault-form'

interface Props {
  readonly enrolmentId: string
  readonly documentId?: string
  readonly copy?: EditorCopy<FileVaultEditorPayload>
  readonly active?: boolean
  readonly disabled: boolean
  readonly onBusyChange: (busy: boolean) => void
  readonly onSaved: () => Promise<void>
  readonly onAnomalyResolved?: () => Promise<void>
  readonly onError: (message: string) => void
}

export function FileVaultEditor({
  enrolmentId,
  documentId,
  copy,
  active = true,
  disabled,
  onBusyChange,
  onSaved,
  onAnomalyResolved,
  onError,
}: Props) {
  const [document, setDocument] = useState<FileVaultEditorDocument | null>(null)
  const [descriptor, setDescriptor] = useState<FileVaultEditorSchema | null>(
    null,
  )
  const ready = descriptor !== null
  const [eligibilityError, setEligibilityError] = useState('')
  const [busy, setBusy] = useState(false)
  const [displayName, setDisplayName] = useState(
    copy?.name ?? 'FileVault recovery custody',
  )
  const [profileIdentifier, setProfileIdentifier] = useState(
    copy?.identifier ?? '',
  )
  const [mode, setMode] = useState<'enforce' | 'escrow_only' | 'exclude'>(
    copy?.payload.mode ?? 'enforce',
  )
  const [values, setValues] = useState<FileVaultValues>({})
  const [message, setMessage] = useState('')
  const [edited, setEdited] = useState(false)
  useUnsavedChanges(active && edited)
  const [anomalies, setAnomalies] = useState<FileVaultAnomalies | null>(null)
  const [confirming, setConfirming] = useState<string | null>(null)
  // The scheduled rotation interval as the select holds it: '' is off.
  const [rotation, setRotation] = useState('')
  const request = useRef<{ fingerprint: string; key: string } | null>(null)
  const saving = useRef(false)
  const hasTarget =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(
      enrolmentId,
    )
  useEffect(() => {
    let live = true
    if (!active)
      return () => {
        live = false
      }
    if (enrolmentId !== '' && !hasTarget)
      return () => {
        live = false
      }
    void Promise.all([
      getFileVaultEditorSchema(hasTarget ? enrolmentId : undefined),
      hasTarget ? getFileVaultAnomalies(enrolmentId) : Promise.resolve(null),
      documentId
        ? getFileVaultEditorDocument(documentId)
        : Promise.resolve(null),
    ])
      .then(([schema, open, existing]) => {
        if (!live) return
        if (existing && hasTarget && existing.enrolmentId !== enrolmentId)
          throw ConsoleAPIError.invalidResponse()
        setDescriptor(schema)
        const initial = existing?.payload ?? copy?.payload
        setValues(
          initial?.mode === 'enforce'
            ? fileVaultValues(initial)
            : {
                ...fileVaultDefaults(schema),
                ...(initial ? fileVaultValues(initial) : {}),
              },
        )
        setAnomalies(open)
        setDocument(existing)
        if (existing) {
          setRotation(
            existing.rotationIntervalMonths === null
              ? ''
              : String(existing.rotationIntervalMonths),
          )
          setDisplayName(existing.displayName)
          setProfileIdentifier(existing.profileIdentifier)
          setMode(existing.payload.mode)
        }
      })
      .catch((error: unknown) => {
        if (live) {
          if (
            error instanceof ConsoleAPIError &&
            error.cause.kind === 'http-status' &&
            (error.cause.status === 400 || error.cause.status === 403)
          )
            setEligibilityError(
              'FileVault policy requires an eligible macOS device enrolment and profile editing authority.',
            )
          else
            onError(
              error instanceof ConsoleAPIError
                ? profileAPIErrorMessage(error)
                : 'FileVault editor is unavailable',
            )
        }
      })
    return () => {
      live = false
    }
  }, [active, copy, enrolmentId, hasTarget, documentId, onError])
  const changed = () => {
    request.current = null
    setEdited(true)
    setMessage('')
  }
  const resolve = async (id: string) => {
    if (!anomalies || confirming !== id || busy || disabled) return
    setBusy(true)
    onBusyChange(true)
    onError('')
    try {
      try {
        await resolveFileVaultAnomaly(
          anomalies.deviceChannelId,
          id,
          anomalies.heldCount,
        )
      } catch (error) {
        setMessage('')
        setConfirming(null)
        // A lost POST response may follow a committed resolution. Re-read
        // before suggesting another destructive action.
        try {
          const current = await getFileVaultAnomalies(enrolmentId)
          setAnomalies(current)
          if (!current.anomalyAuditIds.includes(id)) {
            setMessage('This anomaly is no longer open.')
            try {
              await (onAnomalyResolved ?? onSaved)()
            } catch {
              onError(
                'Anomaly is no longer open, but delivery history could not be refreshed.',
              )
            }
            return
          }
        } catch {
          /* keep the outcome unknown */
        }
        onError(
          error instanceof ConsoleAPIError
            ? profileAPIErrorMessage(error)
            : 'Anomaly outcome unknown. Refresh before trying again.',
        )
        return
      }
      setConfirming(null)
      try {
        setAnomalies(await getFileVaultAnomalies(enrolmentId))
      } catch {
        setMessage('')
        onError(
          'Anomaly resolved, but the current held count could not be loaded. Refresh before another action.',
        )
        return
      }
      setMessage(
        'Anomaly resolved. Custody status was recomputed from current evidence.',
      )
      try {
        await (onAnomalyResolved ?? onSaved)()
      } catch {
        onError(
          'Anomaly resolved, but delivery history could not be refreshed.',
        )
      }
    } finally {
      setBusy(false)
      onBusyChange(false)
    }
  }
  const savedRotation =
    document?.rotationIntervalMonths === null ||
    document?.rotationIntervalMonths === undefined
      ? ''
      : String(document.rotationIntervalMonths)
  const saveRotation = async () => {
    if (
      !document ||
      document.payload.mode === 'exclude' ||
      busy ||
      disabled ||
      rotation === savedRotation
    )
      return
    setBusy(true)
    onBusyChange(true)
    onError('')
    setMessage('')
    try {
      const months = rotation === '' ? null : Number(rotation)
      const saved = await setFileVaultRotationSchedule(document.id, months)
      setDocument({ ...document, rotationIntervalMonths: saved.intervalMonths })
      setMessage(
        saved.intervalMonths === null
          ? 'Scheduled key rotation is off.'
          : "Rotation schedule saved. Each Mac's recovery key is rotated when it is due.",
      )
    } catch (error) {
      onError(
        error instanceof ConsoleAPIError
          ? profileAPIErrorMessage(error)
          : 'Rotation schedule could not be saved',
      )
    } finally {
      setBusy(false)
      onBusyChange(false)
    }
  }
  const rotationChoices = Array.from(
    {
      length:
        fileVaultRotationIntervalBounds.maximum -
        fileVaultRotationIntervalBounds.minimum +
        1,
    },
    (_, index) => fileVaultRotationIntervalBounds.minimum + index,
  )
  const errors = descriptor ? fileVaultErrors(descriptor, mode, values) : []
  const save = async () => {
    if (
      !ready ||
      !hasTarget ||
      busy ||
      disabled ||
      saving.current ||
      !profileIdentifier.trim() ||
      !displayName.trim() ||
      errors.length > 0
    )
      return
    saving.current = true
    setBusy(true)
    onBusyChange(true)
    onError('')
    try {
      const payload: FileVaultEditorPayload = fileVaultPayload(mode, values)
      const input = {
        ...(document ? { documentId: document.id } : {}),
        enrolmentId,
        displayName,
        profileIdentifier,
        payload,
      }
      const fingerprint = JSON.stringify(input)
      if (request.current?.fingerprint !== fingerprint)
        request.current = { fingerprint, key: crypto.randomUUID() }
      const saved = await saveFileVaultEditor(input, request.current.key)
      request.current = null
      setDocument(saved)
      setRotation(
        saved.rotationIntervalMonths === null
          ? ''
          : String(saved.rotationIntervalMonths),
      )
      setMessage(
        mode === 'exclude'
          ? 'Exclusion saved. No profile or escrow certificate was created. Device withdrawal remains pending.'
          : 'Saved. Device effect and key confirmation remain pending.',
      )
      try {
        // The caller may navigate immediately; release the editor's guard first.
        flushSync(() => setEdited(false))
        await onSaved()
      } catch {
        onError(
          'FileVault policy saved, but delivery history could not be refreshed. Refresh history to read the saved revision.',
        )
      }
    } catch (error) {
      onError(
        error instanceof ConsoleAPIError
          ? profileAPIErrorMessage(error)
          : 'FileVault profile could not be saved',
      )
    } finally {
      saving.current = false
      setBusy(false)
      onBusyChange(false)
    }
  }
  return (
    <Panel>
      <h2>FileVault recovery custody</h2>
      <p>
        The escrow certificate is managed by instance custody. This editor never
        accepts certificate bytes, recovery keys or device credentials.
      </p>
      {!ready ? (
        <p>
          {eligibilityError ||
            'Load a macOS device enrolment to edit FileVault policy.'}
        </p>
      ) : (
        <>
          {anomalies?.anomalyAuditIds.map((id) => (
            <div key={id}>
              <p>
                Escrow anomaly {id}. {anomalies.heldCount} held recovery key
                generations cannot be revealed.
              </p>
              {confirming === id ? (
                <>
                  <p>
                    This destroys {anomalies.heldCount} held recovery keys for
                    this Mac if this is the last open anomaly. Current and
                    previous keys are kept.
                  </p>
                  <Button
                    variant="secondary"
                    disabled={disabled || busy}
                    onClick={() => void resolve(id)}
                  >
                    Confirm resolution
                  </Button>
                  <Button
                    variant="secondary"
                    onClick={() => setConfirming(null)}
                  >
                    Cancel
                  </Button>
                </>
              ) : (
                <Button
                  variant="secondary"
                  disabled={disabled || busy}
                  onClick={() => setConfirming(id)}
                >
                  Resolve anomaly
                </Button>
              )}
            </div>
          ))}
          {document && document.payload.mode !== 'exclude' ? (
            <p>
              Certificate locked to instance escrow custody, epoch{' '}
              {document.escrowEpoch}. Certificate payload UUID:{' '}
              {document.certificateUuid}. Escrow payload UUID:{' '}
              {document.escrowUuid}.
            </p>
          ) : null}
          {document?.profileId ? (
            <EditorRevisionDownloadButton
              key={document.revisionId}
              editor="filevault"
              documentId={document.id}
              revisionId={document.revisionId}
            />
          ) : null}
          <p>
            Apple schema revision: {descriptor?.appleRevision}
            {descriptor?.target === undefined
              ? '. Choose a macOS device enrolment before saving.'
              : ''}
          </p>
          <Field id="filevault-profile-id" label="Profile identifier">
            <input
              value={profileIdentifier}
              disabled={disabled || busy || !!document}
              onChange={(e) => {
                changed()
                setProfileIdentifier(e.target.value)
              }}
            />
          </Field>
          <Field id="filevault-name" label="Display name">
            <input
              value={displayName}
              disabled={disabled || busy}
              onChange={(e) => {
                changed()
                setDisplayName(e.target.value)
              }}
            />
          </Field>
          <Field id="filevault-mode" label="Mode">
            <NativeSelect
              value={mode}
              disabled={disabled || busy}
              onChange={(e) => {
                changed()
                setMode(e.target.value as 'enforce' | 'escrow_only' | 'exclude')
              }}
            >
              <option value="enforce">Enforce at next login or logout</option>
              <option value="escrow_only">
                Escrow only (already encrypted Mac)
              </option>
              <option value="exclude">Exclude from FileVault policy</option>
            </NativeSelect>
          </Field>
          {mode === 'exclude' ? (
            <p>
              Exclusion withdraws managed policy. It does not disable encryption
              or destroy recovery keys.
            </p>
          ) : null}
          {descriptor ? (
            <FileVaultFields
              schema={descriptor}
              mode={mode}
              values={values}
              disabled={disabled || busy}
              onChange={(key, value) => {
                changed()
                setValues((current) => ({ ...current, [key]: value }))
              }}
            />
          ) : null}
          {errors.length > 0 ? (
            <ul>
              {errors.map((error) => (
                <li key={error}>{error}</li>
              ))}
            </ul>
          ) : null}
          <Button
            disabled={
              disabled ||
              busy ||
              !hasTarget ||
              !profileIdentifier.trim() ||
              !displayName.trim() ||
              errors.length > 0
            }
            disabledReason={
              !hasTarget
                ? 'Choose a macOS device enrolment to save FileVault policy.'
                : undefined
            }
            onClick={() => void save()}
          >
            Save FileVault policy
          </Button>
          {document && document.payload.mode !== 'exclude' ? (
            <>
              <h3>Recovery key rotation</h3>
              <p>
                The server rotates each Mac&apos;s personal recovery key once
                its escrowed key is this many months old. The new key is
                escrowed before the old one is retired.
              </p>
              <Field id="filevault-rotation-interval" label="Rotate every">
                <NativeSelect
                  value={rotation}
                  disabled={disabled || busy}
                  onChange={(e) => {
                    setMessage('')
                    setRotation(e.target.value)
                  }}
                >
                  <option value="">Off</option>
                  {rotationChoices.map((months) => (
                    <option key={months} value={String(months)}>
                      {months} {months === 1 ? 'month' : 'months'}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
              <Button
                variant="secondary"
                disabled={disabled || busy || rotation === savedRotation}
                onClick={() => void saveRotation()}
              >
                Save rotation schedule
              </Button>
            </>
          ) : null}
          {message ? <p role="status">{message}</p> : null}
        </>
      )}
    </Panel>
  )
}
