import { schemaHelpText } from './schema-help'
import { NativeSelect, Textarea, Input } from '@m7kni/ui'
import { useEffect, useState } from 'react'

import {
  buildCredentialAsset,
  credentialAssetFields,
  type BuiltCredentialAsset,
  type CredentialAssetKind,
  type CredentialValues,
} from './credential-asset-forms'

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

/**
 * The typed form for a credential asset. It can report the built document
 * or the field errors. Secret
 * inputs are password fields that never echo and are never put in the preview.
 */
export function CredentialAssetForm({
  kind,
  values,
  fileName,
  onValuesChange,
  onChange,
}: {
  kind: CredentialAssetKind
  /** The draft, owned by the builder so it survives a change of step. */
  values: CredentialValues
  fileName: string
  onValuesChange: (values: CredentialValues, fileName: string) => void
  onChange?: (built: BuiltCredentialAsset) => void
}) {
  const [touched, setTouched] = useState(false)
  const built = buildCredentialAsset(kind, values)
  useEffect(() => {
    // Mounting again after a step change rebuilds the document from the draft.
    onChange?.(built)
    // The document is rebuilt from the values; onChange is stable per kind.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind, values])
  const set = (key: string, value: string, name: string = fileName) => {
    setTouched(true)
    onValuesChange({ ...values, [key]: value }, name)
  }
  const errors = built.ok || !touched ? {} : built.errors
  return (
    <section
      aria-labelledby="credential-asset-form"
      className="flex flex-col gap-2 py-3"
    >
      <h2 id="credential-asset-form" className="m-0 text-sm font-semibold">
        Credential data
      </h2>
      {credentialAssetFields[kind].map((field) => {
        const id = `credential-${field.key.replace(/[^A-Za-z0-9]/gu, '-')}`
        const error = errors[field.key]
        return (
          <div key={field.key} className="flex flex-col gap-1">
            <label className="text-sm text-ink-muted" htmlFor={id}>
              {field.label}
              {field.required ? ' (required)' : ''}
            </label>
            {field.input === 'checkbox' ? (
              <input
                id={id}
                type="checkbox"
                checked={values[field.key] === 'true'}
                onChange={(event) =>
                  set(field.key, event.target.checked ? 'true' : 'false')
                }
              />
            ) : field.input === 'select' ? (
              <NativeSelect
                id={id}
                value={values[field.key] ?? field.options?.[0] ?? ''}
                onChange={(event) => set(field.key, event.target.value)}
              >
                {(field.options ?? []).map((option) => (
                  <option key={option} value={option}>
                    {option === '' ? 'Not set' : option}
                  </option>
                ))}
              </NativeSelect>
            ) : field.input === 'lines' ? (
              <Textarea
                id={id}
                className="font-mono"
                rows={3}
                value={values[field.key] ?? ''}
                onChange={(event) => set(field.key, event.target.value)}
              />
            ) : field.input === 'file' ? (
              <Input
                id={id}
                type="file"
                onChange={(event) => {
                  const file = event.target.files?.[0]
                  if (file === undefined) return
                  void file
                    .arrayBuffer()
                    .then((buffer) =>
                      set(
                        field.key,
                        bytesToBase64(new Uint8Array(buffer)),
                        file.name,
                      ),
                    )
                }}
              />
            ) : (
              <Input
                id={id}
                className="font-mono"
                type={field.input === 'secret' ? 'password' : 'text'}
                inputMode={field.input === 'integer' ? 'numeric' : undefined}
                autoComplete="off"
                spellCheck={false}
                value={values[field.key] ?? ''}
                onChange={(event) => set(field.key, event.target.value)}
              />
            )}
            {field.input === 'file' && fileName !== '' ? (
              <span className="text-sm font-mono">{fileName}</span>
            ) : null}
            {field.help !== undefined ? (
              <span className="whitespace-pre-line text-sm text-ink-muted">
                {schemaHelpText(field.help)}
              </span>
            ) : null}
            {error !== undefined ? (
              <span role="alert" className="text-sm text-danger">
                {error}
              </span>
            ) : null}
          </div>
        )
      })}
    </section>
  )
}
