import { NativeSelect } from '@m7kni/ui'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router'
import { Button, Field } from '../../components'
import { useOwnHeading } from '../../components/page-header-slot'
import { FileVaultEditor } from '../mdm-profiles/FileVaultEditor'
import { PPPCEditor } from '../mdm-profiles/PPPCEditor'
import { SystemExtensionsEditor } from '../mdm-profiles/SystemExtensionsEditor'
import {
  type EditorCopy,
  getSystemExtensionsEditorDocument,
  getSystemExtensionsEditorSchema,
  parseFileVaultPayload,
  parsePPPCPayload,
  parseSystemExtensionsPayload,
  saveSystemExtensionsEditor,
} from '../mdm-profiles/mdm-profiles-api'
import { readProfileDraft } from './builder-client'

const systemExtensionsAPI = {
  schema: getSystemExtensionsEditorSchema,
  document: getSystemExtensionsEditorDocument,
  save: saveSystemExtensionsEditor,
}

type Draft =
  | {
      readonly kind: 'pppc'
      readonly copy: EditorCopy<ReturnType<typeof parsePPPCPayload>>
    }
  | {
      readonly kind: 'filevault'
      readonly copy: EditorCopy<ReturnType<typeof parseFileVaultPayload>>
    }
  | {
      readonly kind: 'sysext'
      readonly copy: EditorCopy<ReturnType<typeof parseSystemExtensionsPayload>>
    }

export function ProfileDuplicateBuilder({
  id,
  targets,
}: {
  readonly id: string
  readonly targets:
    readonly { readonly id: string; readonly name: string }[] | 'failed' | null
}) {
  const navigate = useNavigate()
  const heading = useOwnHeading()
  const [draft, setDraft] = useState<Draft | 'failed' | null>(null)
  const [enrolmentId, setEnrolmentId] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    void readProfileDraft(id, signal)
      .then(({ kind, name, payload }) => {
        if (signal.aborted) return
        const identity = {
          name: `Copy of ${name}`,
          identifier: `com.brewmdm.copy.${crypto.randomUUID()}`,
        }
        switch (kind) {
          case 'pppc':
            setDraft({
              kind,
              copy: { ...identity, payload: parsePPPCPayload(payload) },
            })
            break
          case 'filevault':
            setDraft({
              kind,
              copy: { ...identity, payload: parseFileVaultPayload(payload) },
            })
            break
          case 'sysext':
            setDraft({
              kind,
              copy: {
                ...identity,
                payload: parseSystemExtensionsPayload(payload),
              },
            })
        }
      })
      .catch(() => {
        if (!signal.aborted) setDraft('failed')
      })
    return () => controller.abort()
  }, [id])
  const editor = {
    enrolmentId,
    disabled: busy,
    onBusyChange: setBusy,
    onError: setError,
    onSaved: async () => {
      void navigate('/library')
    },
  }
  return (
    <section className="flex flex-col items-start gap-3 px-6 py-4">
      <Button
        variant="ghost"
        href={`/library/configuration/profile/${encodeURIComponent(id)}`}
      >
        ‹ Configuration
      </Button>
      <h1 ref={heading}>
        {draft && draft !== 'failed' ? draft.copy.name : 'Duplicate profile'}
      </h1>
      {draft === 'failed' ? (
        <p role="alert">
          Could not load copyable profile settings. Nothing was saved.
        </p>
      ) : null}
      {draft === null ? <p role="status">Loading profile settings…</p> : null}
      {draft && draft !== 'failed' ? (
        <>
          <p>
            No assignments or credentials were copied. Choose a new target to
            open the editor with these settings.
          </p>
          <details>
            <summary>Copied settings</summary>
            <pre className="overflow-auto">
              {JSON.stringify(draft.copy.payload, null, 2)}
            </pre>
          </details>
          <Field id="copy-profile-target" label="Individual device">
            <NativeSelect
              id="copy-profile-target"
              value={enrolmentId}
              disabled={busy || !Array.isArray(targets)}
              onChange={(event) => {
                setError('')
                setEnrolmentId(event.target.value)
              }}
            >
              <option value="">No device selected</option>
              {Array.isArray(targets)
                ? targets.map(
                    (device: {
                      readonly id: string
                      readonly name: string
                    }) => (
                      <option key={device.id} value={device.id}>
                        {device.name}
                      </option>
                    ),
                  )
                : null}
            </NativeSelect>
          </Field>
          {targets === 'failed' ? (
            <p role="alert">Devices could not be loaded.</p>
          ) : null}
          {error ? <p role="alert">{error}</p> : null}
          {enrolmentId === '' ? null : draft.kind === 'pppc' ? (
            <PPPCEditor key={enrolmentId} {...editor} copy={draft.copy} />
          ) : draft.kind === 'filevault' ? (
            <FileVaultEditor
              key={enrolmentId}
              {...editor}
              onAnomalyResolved={async () => {}}
              copy={draft.copy}
            />
          ) : (
            <SystemExtensionsEditor
              key={enrolmentId}
              {...editor}
              copy={draft.copy}
              api={systemExtensionsAPI}
            />
          )}
        </>
      ) : null}
    </section>
  )
}
