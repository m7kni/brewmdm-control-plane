import { Timestamp } from '../../components/timestamp'
import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Button, Field, Panel } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { profileAPIErrorMessage } from './profile-refusal'
import {
  EditorRevisionDownloadButton,
  ProfileDownloadButton,
} from './ProfileDownloadButton'
import {
  getPPPCEditorDocument,
  getPPPCEditorSchema,
  savePPPCEditor,
  type EditorCopy,
  type PPPCEditorDocument,
  type PPPCEditorField,
  type PPPCEditorSchema,
  type PPPCEntry,
  type PPPCPayload,
} from './mdm-profiles-api'
import { pppcDefaults, pppcErrors, pppcFields, pppcServices } from './pppc-form'
import { useUnsavedChanges } from '../../components/unsaved-changes'

interface Props {
  readonly enrolmentId: string
  readonly documentId?: string
  readonly copy?: EditorCopy<PPPCPayload>
  readonly downloadForProfile?: (profileId: string) => string | undefined
  readonly disabled: boolean
  readonly onBusyChange: (busy: boolean) => void
  readonly onSaved: () => Promise<void>
  readonly onError: (message: string) => void
}

// The page keys this component by enrolment/document. A response from an
// unmounted editor cannot repopulate a different target's form.
export function PPPCEditor({
  enrolmentId,
  documentId,
  copy,
  downloadForProfile,
  disabled,
  onBusyChange,
  onSaved,
  onError,
}: Props) {
  const [descriptor, setDescriptor] = useState<PPPCEditorSchema | null>(null)
  const [document, setDocument] = useState<PPPCEditorDocument | null>(null)
  const [displayName, setDisplayName] = useState(
    copy?.name ?? 'Device privacy policy',
  )
  const [profileIdentifier, setProfileIdentifier] = useState(
    copy?.identifier ?? '',
  )
  const [service, setService] = useState('')
  const [payload, setPayload] = useState<PPPCPayload>({ Services: {} })
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [dirty, setDirty] = useState(true)
  // A new or copied policy starts unsaved; only typed input is lost by leaving.
  const [edited, setEdited] = useState(false)
  useUnsavedChanges(edited && dirty)
  const live = useRef(true)
  const inFlight = useRef(false)
  const request = useRef<{ fingerprint: string; key: string } | null>(null)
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

  const setWorking = useCallback((value: boolean) => {
    inFlight.current = value
    if (live.current) {
      setBusy(value)
      busyCallback.current(value)
    }
  }, [])
  const changed = () => {
    request.current = null
    setDirty(true)
    setEdited(true)
    setMessage('')
  }
  const load = useCallback(async () => {
    if (!live.current || inFlight.current) return
    const targetId = enrolmentId.trim()
    if (documentId && !targetId) return
    setWorking(true)
    errorCallback.current('')
    try {
      const [next, current] = await Promise.all([
        getPPPCEditorSchema(targetId || undefined),
        documentId ? getPPPCEditorDocument(documentId) : Promise.resolve(null),
      ])
      if (!live.current) return
      if (current && targetId !== '' && current.enrolmentId !== targetId)
        throw ConsoleAPIError.invalidResponse()
      setDescriptor(next)
      setDocument(current)
      const initial = current?.payload ?? copy?.payload ?? { Services: {} }
      setService(Object.keys(initial.Services)[0] ?? '')
      setPayload(initial)
      if (current) {
        setDisplayName(current.displayName)
        setProfileIdentifier(current.profileIdentifier)
        setDirty(false)
      }
    } catch (caught) {
      if (live.current)
        errorCallback.current(
          editorError(
            'The generated PPPC schema or saved document could not be loaded.',
            caught,
          ),
        )
    } finally {
      setWorking(false)
    }
  }, [copy, documentId, enrolmentId, setWorking])
  useEffect(() => {
    if (documentId || copy) void Promise.resolve().then(load)
  }, [copy, documentId, load])

  const refreshHistory = async (id: string) => {
    const current = await getPPPCEditorDocument(id)
    if (current.enrolmentId !== enrolmentId)
      throw ConsoleAPIError.invalidResponse()
    if (live.current) setDocument(current)
  }
  const save = async () => {
    if (
      !descriptor ||
      disabled ||
      inFlight.current ||
      !dirty ||
      !enrolmentId.trim() ||
      !profileIdentifier.trim() ||
      !displayName.trim() ||
      pppcErrors(descriptor, payload).length
    )
      return
    setWorking(true)
    onError('')
    try {
      const input = {
        ...(document ? { documentId: document.id } : {}),
        enrolmentId,
        displayName,
        profileIdentifier,
        payload: { ...payload },
      }
      const fingerprint = JSON.stringify(input)
      if (request.current?.fingerprint !== fingerprint)
        request.current = { fingerprint, key: crypto.randomUUID() }
      const saved = await savePPPCEditor(input, request.current.key)
      if (!live.current) return
      setDocument(saved.document)
      setDirty(false)
      request.current = null
      setMessage('Saved policy revision. Device effect remains pending.')
      try {
        await refreshHistory(saved.document.id)
        await onSaved()
      } catch (caught) {
        if (live.current)
          onError(
            editorError(
              'Policy saved, but history could not be refreshed. Refresh history to read the saved revision.',
              caught,
            ),
          )
      }
    } catch (caught) {
      if (live.current)
        onError(
          editorError('The privacy policy profile could not be saved.', caught),
        )
    } finally {
      setWorking(false)
    }
  }
  const entries = payload.Services[service] ?? []
  const updateEntries = (next: readonly PPPCEntry[]) => {
    changed()
    const services = { ...payload.Services }
    if (next.length) services[service] = next
    else delete services[service]
    setPayload({ Services: services })
  }
  const selectService = (name: string) => {
    setService(name)
    if (descriptor && name && !Object.hasOwn(payload.Services, name)) {
      changed()
      setPayload({
        Services: {
          ...payload.Services,
          [name]: [pppcDefaults(descriptor, name)],
        },
      })
    }
  }
  const errors = descriptor ? pppcErrors(descriptor, payload) : []
  const services = descriptor ? pppcServices(descriptor) : []
  const fields = descriptor ? pppcFields(descriptor, service) : []
  const locked = busy || disabled
  const downloadId = document && downloadForProfile?.(document.profileId)
  return (
    <Panel>
      <h2>Privacy preferences policy</h2>
      {downloadId ? (
        <ProfileDownloadButton
          key={downloadId}
          enrolmentId={enrolmentId}
          deliveryId={downloadId}
        />
      ) : null}
      <p>
        Requires fresh ordinary profile authority. Saving changes managed
        privacy access for this enrolment; the server validates the exact
        profile and chooses delivery. Acceptance is not device effect.
      </p>
      {!descriptor ? (
        <Button
          variant="secondary"
          disabled={locked || (Boolean(documentId) && !enrolmentId)}
          disabledReason={
            locked
              ? 'Wait for the current profile operation to finish.'
              : documentId && !enrolmentId
                ? 'Enter an enrolment ID to load a saved policy.'
                : undefined
          }
          onClick={() => void load()}
        >
          {documentId ? 'Load saved policy' : 'Load editor'}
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
          <Field id="pppc-display-name" label="Profile name">
            <input
              value={displayName}
              disabled={locked}
              onChange={(event) => {
                changed()
                setDisplayName(event.target.value)
              }}
            />
          </Field>
          <Field
            id="pppc-profile-identifier"
            label="Profile identifier"
            hint={
              document ? 'Identity is immutable across revisions.' : undefined
            }
          >
            <input
              value={profileIdentifier}
              disabled={locked || document !== null}
              onChange={(event) => {
                changed()
                setProfileIdentifier(event.target.value)
              }}
            />
          </Field>
          <Field id="pppc-service" label="Privacy service">
            <NativeSelect
              value={service}
              disabled={locked}
              onChange={(event) => selectService(event.target.value)}
            >
              <option value="">Select service</option>
              {services.map((field) => (
                <option
                  key={field.path}
                  value={field.wireKey}
                  disabled={!field.available}
                >
                  {field.title}
                  {field.available ? '' : ' (unavailable)'}
                  {payload.Services[field.wireKey] ? ' (configured)' : ''}
                </option>
              ))}
              {Object.keys(payload.Services)
                .filter(
                  (name) => !services.some((field) => field.wireKey === name),
                )
                .map((name) => (
                  <option key={name} value={name}>
                    {name} (not in current schema)
                  </option>
                ))}
            </NativeSelect>
          </Field>
          {services
            .filter((field) => !field.available)
            .map((field) => (
              <p key={field.path}>
                {field.title}: {field.reason}
              </p>
            ))}
          <p>{services.find((field) => field.wireKey === service)?.help}</p>
          {entries.map((entry, index) => (
            <fieldset key={index} disabled={locked}>
              <legend>Entry {index + 1}</legend>
              <PPPCEntryFields
                fields={fields}
                entry={entry}
                index={index}
                disabled={locked}
                onChange={(key, value) => {
                  const next = { ...entry }
                  if (value === undefined) delete next[key]
                  else next[key] = value
                  updateEntries(
                    entries.map((existing, position) =>
                      position === index ? next : existing,
                    ),
                  )
                }}
              />
              {Object.keys(entry)
                .filter((key) => !fields.some((field) => field.wireKey === key))
                .map((key) => (
                  <p key={key}>
                    {key}: {String(entry[key])} (retained; unavailable in
                    current schema)
                  </p>
                ))}
              <Button
                variant="secondary"
                disabled={locked}
                onClick={() =>
                  updateEntries(
                    entries.filter((_, position) => position !== index),
                  )
                }
              >
                Remove entry {index + 1}
              </Button>
            </fieldset>
          ))}
          <Button
            variant="secondary"
            disabled={
              locked ||
              !services.some(
                (field) => field.wireKey === service && field.available,
              )
            }
            onClick={() =>
              updateEntries([...entries, pppcDefaults(descriptor, service)])
            }
          >
            Add entry
          </Button>
          {errors.length ? (
            <ul aria-label="Policy validation">
              {errors.map((error, index) => (
                <li key={index}>{error}</li>
              ))}
            </ul>
          ) : null}
          <Button
            disabled={
              locked ||
              !dirty ||
              !enrolmentId.trim() ||
              !displayName.trim() ||
              !profileIdentifier.trim() ||
              errors.length > 0
            }
            disabledReason={
              !enrolmentId.trim()
                ? 'Choose a device enrolment to save this policy.'
                : undefined
            }
            onClick={() => void save()}
          >
            Save and queue policy
          </Button>
          {message ? <p role="status">{message}</p> : null}
          {document ? (
            <>
              <h3>Revision history</h3>
              <p>
                Current revision: <code>{document.revisionId}</code>
              </p>
              <ul aria-label="Revision history">
                {document.revisions?.map((revision) => (
                  <li key={revision.id}>
                    {revision.displayName} · <code>{revision.id}</code> ·{' '}
                    <Timestamp
                      preserveWireTime
                      value={{ kind: 'rfc3339', value: revision.createdAt }}
                    />{' '}
                    <EditorRevisionDownloadButton
                      editor="pppc"
                      documentId={document.id}
                      revisionId={revision.id}
                    />
                  </li>
                ))}
              </ul>
              <Button
                variant="secondary"
                disabled={locked}
                onClick={() => {
                  setWorking(true)
                  void refreshHistory(document.id)
                    .catch((caught) =>
                      onError(
                        editorError('History could not be refreshed.', caught),
                      ),
                    )
                    .finally(() => setWorking(false))
                }}
              >
                Refresh revision history
              </Button>
            </>
          ) : null}
        </>
      )}
    </Panel>
  )
}

export function PPPCEntryFields({
  fields,
  entry,
  index,
  disabled,
  onChange,
}: {
  readonly fields: readonly PPPCEditorField[]
  readonly entry: PPPCEntry
  readonly index: number
  readonly disabled: boolean
  readonly onChange: (key: string, value: string | boolean | undefined) => void
}) {
  return (
    <>
      {fields.map((field) => {
        const value = entry[field.wireKey]
        const locked = disabled || !field.available
        const id = `pppc-${index}-${field.path.replaceAll('.', '-')}`
        const select =
          field.valueType === 'boolean' ||
          (field.range && field.range.length > 0)
        return (
          <Field
            key={field.path}
            id={id}
            label={`${field.title}${field.required ? ' (required)' : ''}`}
            hint={`${field.available ? field.help : field.reason}${field.default !== undefined ? ' Default: ' + field.default + '.' : ''}`}
          >
            {select ? (
              <NativeSelect
                value={value === undefined ? '' : String(value)}
                disabled={locked}
                onChange={(event) =>
                  onChange(
                    field.wireKey,
                    event.target.value === ''
                      ? undefined
                      : field.valueType === 'boolean'
                        ? event.target.value === 'true'
                        : event.target.value,
                  )
                }
              >
                <option value="">Not specified</option>
                {(field.valueType === 'boolean'
                  ? ['true', 'false']
                  : (field.range ?? [])
                ).map((choice) => (
                  <option key={choice} value={choice}>
                    {choice}
                  </option>
                ))}
              </NativeSelect>
            ) : (
              <input
                value={typeof value === 'string' ? value : ''}
                disabled={locked || field.valueType !== 'string'}
                onChange={(event) =>
                  onChange(
                    field.wireKey,
                    event.target.value === '' ? undefined : event.target.value,
                  )
                }
              />
            )}
          </Field>
        )
      })}
    </>
  )
}

function editorError(prefix: string, error: unknown): string {
  return error instanceof ConsoleAPIError
    ? `${prefix} ${profileAPIErrorMessage(error)}`
    : prefix
}
