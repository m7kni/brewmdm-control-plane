import { Timestamp } from '../../components/timestamp'
import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Button, Field, Panel } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { profileAPIErrorMessage } from './profile-refusal'
import {
  ProfileDownloadButton,
  EditorRevisionDownloadButton,
} from './ProfileDownloadButton'
import {
  sysextDefaults,
  sysextFields,
  sysextFromPayload,
  sysextItemField,
  sysextMap,
  type SystemExtensionsEditorSchema,
  type SystemExtensionsForm,
  type SystemExtensionsFormValue,
  type SystemExtensionsPayload,
  type SystemExtensionsTeamRow,
} from './sysext-form'
import { useUnsavedChanges } from '../../components/unsaved-changes'

export interface SystemExtensionsEditorDocument {
  readonly id: string
  readonly revisionId: string
  readonly profileId: string
  readonly enrolmentId: string
  readonly profileIdentifier: string
  readonly profileUuid: string
  readonly payloadUuid: string
  readonly displayName: string
  readonly payload: SystemExtensionsPayload
  readonly revisions?: readonly {
    readonly id: string
    readonly profileId: string
    readonly displayName: string
    readonly createdAt: string
  }[]
}
export interface SystemExtensionsEditorSaveRequest {
  readonly documentId?: string
  readonly enrolmentId: string
  readonly displayName: string
  readonly profileIdentifier: string
  readonly payload: SystemExtensionsPayload
}
// The profiles page supplies the established authenticated transport/parsers.
// This component does not invent routes, CSRF handling or save authority.
export interface SystemExtensionsEditorAPI {
  readonly schema: (
    enrolmentId?: string,
  ) => Promise<SystemExtensionsEditorSchema>
  readonly document: (
    documentId: string,
  ) => Promise<SystemExtensionsEditorDocument>
  readonly save: (
    request: SystemExtensionsEditorSaveRequest,
    key: string,
  ) => Promise<{ readonly document: SystemExtensionsEditorDocument }>
}
interface Props {
  readonly enrolmentId: string
  readonly documentId?: string
  readonly copy?: {
    readonly name: string
    readonly identifier: string
    readonly payload: SystemExtensionsEditorDocument['payload']
  }
  readonly downloadForProfile?: (profileId: string) => string | undefined
  readonly api: SystemExtensionsEditorAPI
  readonly disabled: boolean
  readonly onBusyChange: (busy: boolean) => void
  readonly onSaved: () => Promise<void>
  readonly onError: (message: string) => void
}

// As with PPPC, the profiles page must key this editor by enrolment/document.
export function SystemExtensionsEditor({
  enrolmentId,
  documentId,
  copy,
  downloadForProfile,
  api,
  disabled,
  onBusyChange,
  onSaved,
  onError,
}: Props) {
  const [descriptor, setDescriptor] =
    useState<SystemExtensionsEditorSchema | null>(null)
  const [document, setDocument] =
    useState<SystemExtensionsEditorDocument | null>(null)
  const [form, setForm] = useState<SystemExtensionsForm>({})
  const [name, setName] = useState(copy?.name ?? 'System extensions policy')
  const [identifier, setIdentifier] = useState(copy?.identifier ?? '')
  const [busy, setBusy] = useState(false)
  const [dirty, setDirty] = useState(true)
  // A new or copied policy starts unsaved; only typed input is lost by leaving.
  const [edited, setEdited] = useState(false)
  useUnsavedChanges(edited && dirty)
  const [message, setMessage] = useState('')
  const live = useRef(true)
  const inFlight = useRef(false)
  const receipt = useRef<{ fingerprint: string; key: string } | null>(null)
  const busyCallback = useRef(onBusyChange)
  const errorCallback = useRef(onError)
  useEffect(() => {
    busyCallback.current = onBusyChange
  }, [onBusyChange])
  useEffect(() => {
    errorCallback.current = onError
  }, [onError])
  useEffect(() => {
    live.current = true
    return () => {
      live.current = false
      busyCallback.current(false)
    }
  }, [])
  const working = useCallback((value: boolean) => {
    inFlight.current = value
    if (live.current) {
      setBusy(value)
      busyCallback.current(value)
    }
  }, [])
  const load = useCallback(async () => {
    if (!live.current || inFlight.current) return
    const targetId = enrolmentId.trim()
    if (documentId && !targetId) return
    working(true)
    errorCallback.current('')
    try {
      const [schema, current] = await Promise.all([
        api.schema(targetId || undefined),
        documentId ? api.document(documentId) : Promise.resolve(null),
      ])
      if (!live.current) return
      if (current && targetId !== '' && current.enrolmentId !== targetId)
        throw ConsoleAPIError.invalidResponse()
      setDescriptor(schema)
      setDocument(current)
      const initial = current?.payload ?? copy?.payload
      setForm(
        initial ? sysextFromPayload(schema, initial) : sysextDefaults(schema),
      )
      if (current) {
        setName(current.displayName)
        setIdentifier(current.profileIdentifier)
        setDirty(false)
      }
    } catch (caught) {
      if (live.current)
        errorCallback.current(
          editorError(
            'The system-extensions schema or document could not be loaded.',
            caught,
          ),
        )
    } finally {
      working(false)
    }
  }, [api, copy, documentId, enrolmentId, working])
  useEffect(() => {
    if (documentId || copy) void Promise.resolve().then(load)
  }, [copy, documentId, load])
  const refreshHistory = async () => {
    if (!document || disabled || inFlight.current) return
    working(true)
    try {
      const current = await api.document(document.id)
      if (current.enrolmentId !== enrolmentId)
        throw ConsoleAPIError.invalidResponse()
      if (live.current) setDocument(current)
    } catch (caught) {
      if (live.current)
        onError(editorError('Saved history could not be refreshed.', caught))
    } finally {
      working(false)
    }
  }
  const changed = () => {
    receipt.current = null
    setDirty(true)
    setEdited(true)
    setMessage('')
  }
  const update = (key: string, value: SystemExtensionsFormValue) => {
    changed()
    setForm((current) => ({ ...current, [key]: value }))
  }
  const mapped = descriptor
    ? sysextMap(descriptor, form, document?.payload ?? copy?.payload)
    : { payload: {}, errors: [] }
  const save = async () => {
    if (
      !descriptor ||
      disabled ||
      inFlight.current ||
      !dirty ||
      !enrolmentId.trim() ||
      !name.trim() ||
      !identifier.trim() ||
      mapped.errors.length
    )
      return
    working(true)
    onError('')
    try {
      const input = {
        ...(document ? { documentId: document.id } : {}),
        enrolmentId,
        displayName: name,
        profileIdentifier: identifier,
        payload: mapped.payload,
      }
      const fingerprint = JSON.stringify(input)
      if (receipt.current?.fingerprint !== fingerprint)
        receipt.current = { fingerprint, key: crypto.randomUUID() }
      const saved = await api.save(input, receipt.current.key)
      if (!live.current) return
      if (saved.document.enrolmentId !== enrolmentId)
        throw ConsoleAPIError.invalidResponse()
      setDocument(saved.document)
      setDirty(false)
      receipt.current = null
      setMessage('Saved policy revision. Device effect remains pending.')
      try {
        const current = await api.document(saved.document.id)
        if (current.enrolmentId !== enrolmentId)
          throw ConsoleAPIError.invalidResponse()
        if (live.current) {
          setDocument(current)
          await onSaved()
        }
      } catch (caught) {
        if (live.current)
          onError(
            editorError(
              'Policy saved, but history could not be refreshed.',
              caught,
            ),
          )
      }
    } catch (caught) {
      if (live.current)
        onError(
          editorError(
            'The system-extensions policy could not be saved.',
            caught,
          ),
        )
    } finally {
      working(false)
    }
  }
  const locked = busy || disabled
  const downloadId = document && downloadForProfile?.(document.profileId)
  return (
    <Panel>
      <h2>System extensions policy</h2>
      {downloadId ? (
        <ProfileDownloadButton
          key={downloadId}
          enrolmentId={enrolmentId}
          deliveryId={downloadId}
        />
      ) : null}
      <p>
        The server authorises and validates the exact profile, then chooses
        delivery. A saved revision is not evidence of device effect.
      </p>
      {!descriptor ? (
        <Button
          variant="secondary"
          disabled={locked || (Boolean(documentId) && !enrolmentId)}
          onClick={() => void load()}
        >
          Load system extensions editor
        </Button>
      ) : (
        <>
          <p>
            Apple schema revision: <code>{descriptor.appleRevision}</code>.
            {descriptor.target ? (
              <>
                {' '}
                Target: {descriptor.target.OS} {descriptor.target.OSVersion},{' '}
                {descriptor.target.Channel} channel.
              </>
            ) : (
              ' Choose a device enrolment before saving.'
            )}
          </p>
          <Field id="sysext-display-name" label="Profile name">
            <input
              value={name}
              disabled={locked}
              onChange={(event) => {
                changed()
                setName(event.target.value)
              }}
            />
          </Field>
          <Field
            id="sysext-profile-identifier"
            label="Profile identifier"
            hint={
              document ? 'Identity is immutable across revisions.' : undefined
            }
          >
            <input
              value={identifier}
              disabled={locked || Boolean(document)}
              onChange={(event) => {
                changed()
                setIdentifier(event.target.value)
              }}
            />
          </Field>
          {sysextFields(descriptor).map((field) => {
            const value = form[field.wireKey]
            const unavailable = locked || !field.available
            const item = sysextItemField(descriptor, field)
            const hint = `${field.help}${field.available ? '' : ` ${field.reason ?? 'Unavailable for this target.'}`}${item?.range ? ` Allowed values: ${item.range.join(', ')}.` : ''}`
            const rows = Array.isArray(value)
              ? (value as readonly SystemExtensionsTeamRow[])
              : []
            return (
              <fieldset key={field.path} disabled={locked}>
                <legend>{field.title}</legend>
                <p>{hint}</p>
                {field.valueType === 'boolean' ? (
                  <Field id={`sysext-${field.wireKey}`} label={field.title}>
                    <NativeSelect
                      disabled={unavailable}
                      value={value === undefined ? '' : String(value)}
                      onChange={(event) =>
                        update(
                          field.wireKey,
                          event.target.value === ''
                            ? undefined
                            : event.target.value === 'true',
                        )
                      }
                    >
                      <option value="">
                        Not specified
                        {field.default
                          ? ` (Apple default: ${field.default})`
                          : ''}
                      </option>
                      <option value="true">Yes</option>
                      <option value="false">No</option>
                    </NativeSelect>
                  </Field>
                ) : field.valueType === 'array' ? (
                  <Field
                    id={`sysext-${field.wireKey}`}
                    label={`${field.title} — one identifier per line`}
                  >
                    <textarea
                      disabled={unavailable}
                      value={typeof value === 'string' ? value : ''}
                      onChange={(event) =>
                        update(field.wireKey, event.target.value)
                      }
                    />
                  </Field>
                ) : field.valueType === 'dictionary' ? (
                  <>
                    {rows.map((row, index) => (
                      <div key={index}>
                        <Field
                          id={`sysext-${field.wireKey}-${index}-team`}
                          label={`Team identifier ${index + 1}`}
                        >
                          <input
                            disabled={unavailable}
                            value={row.team}
                            onChange={(event) =>
                              update(
                                field.wireKey,
                                rows.map((current, position) =>
                                  position === index
                                    ? { ...current, team: event.target.value }
                                    : current,
                                ),
                              )
                            }
                          />
                        </Field>
                        <Field
                          id={`sysext-${field.wireKey}-${index}-values`}
                          label={`${item?.title ?? 'Identifiers'} — one per line`}
                        >
                          <textarea
                            disabled={unavailable}
                            value={row.values}
                            onChange={(event) =>
                              update(
                                field.wireKey,
                                rows.map((current, position) =>
                                  position === index
                                    ? { ...current, values: event.target.value }
                                    : current,
                                ),
                              )
                            }
                          />
                        </Field>
                        <Button
                          variant="secondary"
                          disabled={unavailable}
                          onClick={() =>
                            update(
                              field.wireKey,
                              rows.filter((_, position) => position !== index),
                            )
                          }
                        >
                          Remove team {index + 1}
                        </Button>
                      </div>
                    ))}
                    <Button
                      variant="secondary"
                      disabled={unavailable}
                      onClick={() =>
                        update(field.wireKey, [
                          ...rows,
                          { team: '', values: '' },
                        ])
                      }
                    >
                      Add team to {field.title}
                    </Button>
                  </>
                ) : (
                  <p>This field cannot be edited by this named editor.</p>
                )}
                {value !== undefined && (
                  <Button
                    variant="secondary"
                    onClick={() => update(field.wireKey, undefined)}
                  >
                    Omit {field.title}
                  </Button>
                )}
              </fieldset>
            )
          })}
          {mapped.errors.length > 0 && (
            <ul role="alert">
              {mapped.errors.map((error) => (
                <li key={error}>{error}</li>
              ))}
            </ul>
          )}
          <Button
            disabled={
              locked ||
              !dirty ||
              !enrolmentId.trim() ||
              !name.trim() ||
              !identifier.trim() ||
              mapped.errors.length > 0
            }
            disabledReason={
              !enrolmentId.trim()
                ? 'Choose a device enrolment to save this policy.'
                : undefined
            }
            onClick={() => void save()}
          >
            Save system extensions policy
          </Button>
          {document && (
            <Button
              variant="secondary"
              disabled={locked}
              onClick={() => void refreshHistory()}
            >
              Refresh saved history
            </Button>
          )}
          <p role="status">{message}</p>
          {document?.revisions && (
            <>
              <p>
                Downloads here contain saved authoring bytes, not unsaved edits
                or the profile delivered to a device.
              </p>
              <ul aria-label="Saved revisions">
                {document.revisions.map((revision) => (
                  <li key={`${document.id}:${revision.id}`}>
                    {revision.displayName} —{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: revision.createdAt }}
                    />{' '}
                    <EditorRevisionDownloadButton
                      editor="sysext"
                      documentId={document.id}
                      revisionId={revision.id}
                    />
                  </li>
                ))}
              </ul>
            </>
          )}
        </>
      )}
    </Panel>
  )
}
function editorError(prefix: string, error: unknown) {
  return error instanceof ConsoleAPIError
    ? `${prefix} ${profileAPIErrorMessage(error)}`
    : prefix
}
