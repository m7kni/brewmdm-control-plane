import { useEffect, useMemo, useRef, useState } from 'react'
import { NativeSelect } from '@m7kni/ui'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Field } from '../../components'
import {
  consoleAPIErrorMessage,
  ConsoleAPIError,
} from '../../lib/console-api-error'
import { SettingOverlapNotice } from '../mdm-configuration/SettingOverlapNotice'
import {
  assignBaselineDeclaration,
  uploadMDMProfile,
} from '../mdm-profiles/mdm-profiles-api'
import { safariRestrictionsBytes } from '../mdm-profiles/profile-baseline-form'
import {
  BuilderFields,
  initialBuilderPayload,
  SupportFacts,
} from './BuilderFields'
import {
  getBuilderType,
  listBuilderTypes,
  productivitySchemas,
  readBuilderDocument,
  saveBuilderDeclaration,
  type BuilderSummary,
  type BuilderType,
} from './builder-api'
import type { MDMDeclarations } from './mdm-declarations-api'
import { useUnsavedChanges } from '../../components/unsaved-changes'

/** Origin identifies the authoring workflow, independently of the signed-in role. */
export function isAuthoredDeclaration(item: MDMDeclarations['items'][number]) {
  return item.origin === 'operator'
}

const safariKeys = new Set([
  'allowSafari',
  'allowSafariHistoryClearing',
  'allowSafariPrivateBrowsing',
  'allowSafariSummary',
  'safariAcceptCookies',
  'safariAllowAutoFill',
  'safariAllowJavaScript',
  'safariAllowPopups',
  'safariForceFraudWarning',
])
function group(schema: string): string {
  if (
    schema === 'intelligence.settings' ||
    schema === 'external-intelligence.settings'
  )
    return 'AI controls'
  if (schema.startsWith('safari.') || schema === 'com.apple.applicationaccess')
    return 'Safari and website privacy'
  if (schema.startsWith('screensharing.')) return 'Screen sharing'
  return 'Productivity and refresh'
}
function message(error: unknown): string {
  return error instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(error)
    : 'The configuration request failed.'
}

export function ProductivityBuilder({
  configured,
  onSaved,
  onCatalogueError,
}: {
  readonly configured: MDMDeclarations | null
  readonly onSaved: () => void
  // The builder lives in a drawer opened from the toolbar; a failed catalogue
  // read is also reported to the page so it is not hidden behind the drawer.
  readonly onCatalogueError?: (message: string) => void
}) {
  const { administrativeAuthority, hasCapability, sessionIdentity } =
    useCapabilities()
  const canEdit = hasCapability('operations.create')
  // Reopening reads a saved payload, unlike inspecting a schema or a new draft.
  const canReopen = canEdit && administrativeAuthority
  // A changed browser session unmounts all editor state and in-flight handlers.
  const scope = useMemo(
    () => ({ identity: sessionIdentity, key: crypto.randomUUID() }),
    [sessionIdentity],
  )
  return (
    <Workspace
      key={scope.key}
      canEdit={canEdit}
      canReopen={canReopen}
      configured={configured}
      onSaved={onSaved}
      onCatalogueError={onCatalogueError}
    />
  )
}
function Workspace({
  canEdit,
  canReopen,
  configured,
  onSaved,
  onCatalogueError,
}: {
  readonly canEdit: boolean
  readonly canReopen: boolean
  readonly configured: MDMDeclarations | null
  readonly onSaved: () => void
  readonly onCatalogueError?: (message: string) => void
}) {
  const [types, setTypes] = useState<readonly BuilderSummary[]>([])
  const [selected, setSelected] = useState<BuilderType | null>(null)
  const [payload, setPayload] = useState<Record<string, unknown>>({})
  const [identifier, setIdentifier] = useState('')
  const [enrolment, setEnrolment] = useState('')
  const [saved, setSaved] = useState('')
  const [revision, setRevision] = useState('')
  const [dirty, setDirty] = useState(false)
  const [edited, setEdited] = useState(false)
  useUnsavedChanges(edited && dirty)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [assigned, setAssigned] = useState<{
    kind: 'declaration' | 'profile'
    identifier: string
    enrolmentId: string
  } | null>(null)
  // The typed target is kept by nothing until it is assigned.
  useUnsavedChanges(
    enrolment.trim() !== '' && enrolment.trim() !== assigned?.enrolmentId,
  )
  const [busy, setBusy] = useState(false)
  const [scope, setScope] = useState<'System' | 'User'>('System')
  const [profileSaved, setProfileSaved] = useState(false)
  const [profileIdentity, setProfileIdentity] = useState(() => ({
    profileUuid: crypto.randomUUID(),
    payloadUuid: crypto.randomUUID(),
  }))
  const savedProfileBytes = useRef<Uint8Array | null>(null)
  const flight = useRef(false)
  const live = useRef(true)
  const readController = useRef<AbortController | null>(null)
  const receipt = useRef<{ fingerprint: string; key: string } | null>(null)
  const form = useRef<HTMLFormElement>(null)
  const catalogueError = useRef(onCatalogueError)
  useEffect(() => {
    catalogueError.current = onCatalogueError
  }, [onCatalogueError])
  useEffect(() => {
    live.current = true
    const controller = new AbortController()
    void listBuilderTypes(controller.signal)
      .then((items) => {
        if (!controller.signal.aborted)
          setTypes(
            items.filter(
              (t) =>
                (t.family === 'declaration' &&
                  productivitySchemas.some((s) => s === t.schema)) ||
                (t.family === 'profile' &&
                  t.schema === 'com.apple.applicationaccess'),
            ),
          )
      })
      .catch((e: unknown) => {
        if (controller.signal.aborted) return
        setError(message(e))
        catalogueError.current?.(message(e))
      })
    return () => {
      live.current = false
      controller.abort()
      readController.current?.abort()
    }
  }, [])
  const open = async (type: BuilderSummary, id?: string) => {
    if (flight.current) return
    flight.current = true
    setBusy(true)
    setError('')
    setNotice('')
    setAssigned(null)
    setSelected(null)
    const controller = new AbortController()
    readController.current = controller
    try {
      let descriptor = await getBuilderType(
        type.family,
        type.schema,
        controller.signal,
      )
      if (type.family === 'profile')
        descriptor = {
          ...descriptor,
          fields: descriptor.fields.filter((f) => safariKeys.has(f.path)),
        }
      const document = id
        ? await readBuilderDocument(id, controller.signal)
        : null
      if (document && document.type !== descriptor.payloadType)
        throw ConsoleAPIError.invalidResponse()
      if (!live.current || controller.signal.aborted) return
      setSelected(descriptor)
      savedProfileBytes.current = null
      setProfileSaved(false)
      if (descriptor.family === 'profile')
        setProfileIdentity({
          profileUuid: crypto.randomUUID(),
          payloadUuid: crypto.randomUUID(),
        })
      setPayload(document?.payload ?? initialBuilderPayload(descriptor))
      setIdentifier(document?.identifier ?? '')
      setSaved(document?.declarationId ?? '')
      setRevision(document?.revisionId ?? '')
      setDirty(!document)
      setEdited(false)
      receipt.current = null
    } catch (e) {
      if (live.current && !controller.signal.aborted) setError(message(e))
    } finally {
      flight.current = false
      if (live.current) setBusy(false)
    }
  }
  const mutate = async (assign: boolean) => {
    if (
      !canEdit ||
      flight.current ||
      !selected ||
      (assign &&
        (dirty || (selected.family === 'profile' ? !profileSaved : !saved))) ||
      !form.current?.reportValidity() ||
      !enrolment.trim() ||
      (!assign && !identifier.trim())
    )
      return
    flight.current = true
    setBusy(true)
    setError('')
    setNotice('')
    setAssigned(null)
    const input = {
      ...(saved ? { declarationId: saved } : {}),
      identifier: identifier.trim(),
      type: selected.payloadType,
      payload,
      enrolmentId: enrolment.trim(),
    }
    const fingerprint = JSON.stringify({
      assign,
      input,
      scope,
      profileIdentity,
    })
    if (receipt.current?.fingerprint !== fingerprint)
      receipt.current = { fingerprint, key: crypto.randomUUID() }
    try {
      if (selected.family === 'profile') {
        const bytes = assign
          ? savedProfileBytes.current
          : safariRestrictionsBytes(
              payload,
              {
                ...profileIdentity,
                identifier: identifier.trim(),
                displayName: 'Safari privacy restrictions',
              },
              scope,
            )
        if (bytes === null) throw ConsoleAPIError.invalidResponse()
        const delivery = await uploadMDMProfile(
          enrolment.trim(),
          bytes,
          receipt.current.key,
        )
        if (
          delivery.profileIdentifier !== identifier.trim() ||
          delivery.profileUuid !== profileIdentity.profileUuid ||
          delivery.source !== 'raw_upload' ||
          delivery.payloadTypes.length !== 1 ||
          delivery.payloadTypes[0] !== selected.payloadType
        )
          throw ConsoleAPIError.invalidResponse()
        if (!live.current) return
        savedProfileBytes.current = bytes.slice()
        setProfileSaved(true)
        setDirty(false)
      } else if (assign) {
        await assignBaselineDeclaration(
          saved,
          enrolment.trim(),
          receipt.current.key,
        )
      } else {
        const id = await saveBuilderDeclaration(input, receipt.current.key)
        if (!live.current) return
        setSaved(id)
        setRevision('')
        setDirty(false)
      }
      if (!live.current) return
      receipt.current = null
      setAssigned({
        kind: selected.family,
        identifier: input.identifier,
        enrolmentId: input.enrolmentId,
      })
      setNotice(
        assign && selected.family === 'declaration'
          ? 'Declaration assigned. Device effect remains pending.'
          : 'Configuration saved and assigned. Device effect remains pending.',
      )
      onSaved()
    } catch (e) {
      if (live.current) setError(message(e))
    } finally {
      flight.current = false
      if (live.current) setBusy(false)
    }
  }
  return (
    <>
      <p>
        Generated Apple schema fields. The server qualifies OS, enrollment,
        scope, supervision and channel at save and assignment. Configuration is
        intent, not device effect. Existing declarative enablement and
        activation are required; this builder does not create them.
      </p>
      {!canEdit ? (
        <p>
          This session can inspect schema support but cannot save or assign
          configurations.
        </p>
      ) : !canReopen ? (
        <p>Only an Owner or Admin can reopen saved declarations.</p>
      ) : null}
      {[
        'AI controls',
        'Safari and website privacy',
        'Screen sharing',
        'Productivity and refresh',
      ].map((name) => (
        <section key={name}>
          <h3>{name}</h3>
          {name === 'AI controls' ? (
            <p>
              Apple Intelligence and external intelligence remain distinct wire
              declarations.
            </p>
          ) : null}
          <ul>
            {types
              .filter((t) => group(t.schema) === name)
              .map((t) => (
                <li key={`${t.family}/${t.schema}`}>
                  <Button
                    variant="secondary"
                    disabled={busy}
                    onClick={() => void open(t)}
                  >
                    {t.schema}
                  </Button>
                </li>
              ))}
          </ul>
        </section>
      ))}
      {canReopen && configured ? (
        <section>
          <h3>Reopen saved declarations</h3>
          <p>
            Loads the current persisted server revision, not a retained draft.
            Only admitted operator configurations without cohort-owned
            assignments can be reopened.
          </p>
          <ul>
            {configured.items
              .filter(
                (item) =>
                  isAuthoredDeclaration(item) &&
                  types.some(
                    (t) =>
                      t.family === 'declaration' && t.payloadType === item.type,
                  ),
              )
              .map((item) => (
                <li key={item.id}>
                  <Button
                    variant="secondary"
                    disabled={busy}
                    onClick={() => {
                      const t = types.find(
                        (t) =>
                          t.family === 'declaration' &&
                          t.payloadType === item.type,
                      )
                      if (t) void open(t, item.id)
                    }}
                  >
                    Reopen {item.identifier}
                  </Button>
                </li>
              ))}
          </ul>
        </section>
      ) : null}
      {error ? <p role="alert">{error}</p> : null}
      {busy ? <p role="status">Loading or saving configuration…</p> : null}
      {notice ? <p role="status">{notice}</p> : null}
      {assigned ? (
        <SettingOverlapNotice
          kind={assigned.kind}
          identifier={assigned.identifier}
          enrolmentIds={[assigned.enrolmentId]}
        />
      ) : null}
      {selected ? (
        <form ref={form} onSubmit={(e) => e.preventDefault()}>
          <h3>{selected.schema} editor</h3>
          <p>{selected.help}</p>
          <code>{selected.payloadType}</code>
          <SupportFacts rows={selected.support} />
          {revision ? (
            <p>
              Reopened server revision: <code>{revision}</code>
            </p>
          ) : null}
          <fieldset disabled={busy || !canEdit}>
            <legend>Configuration document</legend>
            <Field
              id="builder-identifier"
              label="Declaration or profile identifier"
            >
              <input
                required
                value={identifier}
                disabled={Boolean(saved) || profileSaved}
                onChange={(e) => {
                  setIdentifier(e.target.value)
                  setDirty(true)
                  setEdited(true)
                }}
              />
            </Field>
            <Field
              id="builder-enrolment"
              label="Target enrollment ID"
              hint="Use the exact device or user-channel enrollment permitted by the schema. Safari and math on macOS require user scope."
            >
              <input
                required
                value={enrolment}
                onChange={(e) => {
                  setEnrolment(e.target.value)
                  setNotice('')
                  setAssigned(null)
                }}
              />
            </Field>
            {selected.family === 'profile' ? (
              <Field id="builder-profile-scope" label="Profile scope">
                <NativeSelect
                  value={scope}
                  onChange={(e) => {
                    setScope(e.target.value as 'System' | 'User')
                    setDirty(true)
                    setEdited(true)
                    setNotice('')
                    setAssigned(null)
                    savedProfileBytes.current = null
                    receipt.current = null
                  }}
                >
                  <option>System</option>
                  <option>User</option>
                </NativeSelect>
              </Field>
            ) : null}
            <BuilderFields
              type={selected}
              payload={payload}
              onChange={(next) => {
                setPayload(next)
                setDirty(true)
                setEdited(true)
                setNotice('')
                setAssigned(null)
              }}
            />
          </fieldset>
          <Button
            disabled={
              busy ||
              !canEdit ||
              !dirty ||
              !enrolment.trim() ||
              !identifier.trim()
            }
            onClick={() => void mutate(false)}
          >
            Save and assign configuration
          </Button>
          {profileSaved ? (
            <>
              <p>
                Saved through unsigned-profile custody. The profile identity is
                retained for assignment retries; reopening profile bytes is not
                provided by this declaration-document reader.
              </p>
              <Button
                variant="secondary"
                disabled={busy || !canEdit || dirty || !enrolment.trim()}
                onClick={() => void mutate(true)}
              >
                Assign saved profile to target
              </Button>
            </>
          ) : null}
          {saved ? (
            <>
              <p>
                Saved declaration ID: <code>{saved}</code>
              </p>
              <Button
                variant="secondary"
                disabled={busy || !canEdit || dirty || !enrolment.trim()}
                onClick={() => void mutate(true)}
              >
                Assign saved declaration to target
              </Button>
              <p>
                Change the target enrollment to assign the saved revision to
                another channel.
                {canReopen
                  ? ' Reopen it above to read its persisted payload.'
                  : null}
              </p>
            </>
          ) : null}
        </form>
      ) : null}
    </>
  )
}
