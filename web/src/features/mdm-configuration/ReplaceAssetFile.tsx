import { Input } from '@m7kni/ui'
import { useId, useRef, useState } from 'react'
import { Button, StatusWord } from '../../components'
import { limitMebibytes, mebibytes, replaceFileFailure } from './builder-errors'
import {
  assetUploadLimitsText,
  maximumUploadBytes,
  uploadDeclarationFile,
} from './builder-save'
import { CredentialAssetForm } from './CredentialAssetForm'
import {
  buildCredentialAsset,
  credentialAssetKinds,
  type CredentialValues,
} from './credential-asset-forms'

interface PickedFile {
  readonly name: string
  readonly bytes: Uint8Array
}

interface Outcome {
  readonly ok: boolean
  readonly text: string
}

const emptyCredentialDraft = { values: {}, fileName: '', identity: {} }

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

// The server derives the Reference and Authentication of a hosted file from
// the upload, so a replacement sends the payload without them.
export function replacementPayload(
  payload: Record<string, unknown>,
): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(payload).filter(
      ([key]) => key !== 'Reference' && key !== 'Authentication',
    ),
  )
}

// One Idempotency-Key per replacement request: a retry of the same file with
// the same content type reuses it, so it is not saved twice, and a new file or
// a changed content type is a different request with a new key.
export interface ReplacementRequest {
  readonly file: object
  readonly contentType: string
  readonly key: string
}

export function replacementRequest(
  previous: ReplacementRequest | null,
  file: object,
  contentType: string,
  mint: () => string,
): ReplacementRequest {
  return previous !== null &&
    previous.file === file &&
    previous.contentType === contentType
    ? previous
    : { file, contentType, key: mint() }
}

export function currentAssetContentType(
  payload: Record<string, unknown>,
): string {
  const contentType = record(payload.Reference).ContentType
  return typeof contentType === 'string' ? contentType : ''
}

// Edit mode replaces the file of a hosted asset in place: the identifier
// stays, the server saves a new revision with a new download location, and
// assigned devices fetch the new file at their next sync. A device that read
// the earlier revision can still download the earlier file.
export function ReplaceAssetFile({
  declarationId,
  type,
  identifier,
  payload,
  onReplaced,
}: {
  readonly declarationId: string
  readonly type: string
  readonly identifier: string
  readonly payload: Record<string, unknown>
  readonly onReplaced?: () => void
}) {
  const fileId = useId()
  const mediaId = useId()
  const [picked, setPicked] = useState<PickedFile | null>(null)
  const [contentType, setContentType] = useState(
    currentAssetContentType(payload),
  )
  const [busy, setBusy] = useState(false)
  const [outcome, setOutcome] = useState<Outcome | null>(null)
  const request = useRef<ReplacementRequest | null>(null)
  const [draft, setDraft] = useState<{
    readonly values: CredentialValues
    readonly fileName: string
    readonly identity: object
  }>(emptyCredentialDraft)
  const [completed, setCompleted] = useState(0)
  const credentialKind = credentialAssetKinds[type]
  const credential =
    credentialKind === undefined
      ? null
      : buildCredentialAsset(credentialKind, draft.values)
  const file =
    credential === null
      ? picked === null
        ? null
        : { ...picked, contentType }
      : credential.ok
        ? {
            name: 'credential.json',
            bytes: credential.bytes,
            contentType: credential.contentType,
          }
        : null
  const limit = maximumUploadBytes(type, file?.contentType ?? contentType)
  const tooLarge = file !== null && file.bytes.length > limit
  const source = credentialKind === undefined ? picked : draft.identity
  const label =
    credentialKind === undefined ? 'Replace file' : 'Replace credential'

  const replace = () => {
    if (file === null || source === null || tooLarge || file.contentType === '')
      return
    request.current = replacementRequest(
      request.current,
      source,
      file.contentType,
      () => `asset-replace-${crypto.randomUUID()}`,
    )
    setBusy(true)
    setOutcome(null)
    uploadDeclarationFile(
      {
        declarationId,
        type,
        identifier,
        payload: replacementPayload(payload),
        enrolmentIds: [],
        file,
      },
      request.current.key,
    )
      .then(() => {
        setOutcome({
          ok: true,
          text:
            credentialKind === undefined
              ? `Replaced with ${file.name} in a new revision. Assigned devices download it at their next sync.`
              : 'Credential replaced. Assigned devices get the new revision at their next sync.',
        })
        request.current = null
        setPicked(null)
        setDraft(emptyCredentialDraft)
        setCompleted((count) => count + 1)
        onReplaced?.()
      })
      .catch((error: unknown) =>
        setOutcome({ ok: false, text: replaceFileFailure(error) }),
      )
      .finally(() => setBusy(false))
  }

  return (
    <section
      aria-label={label}
      className="grid gap-2 border-b border-border py-3 md:grid-cols-2"
    >
      <div className="flex flex-col gap-1">
        {credentialKind === undefined ? (
          <label className="font-medium" htmlFor={fileId}>
            {label}
          </label>
        ) : (
          <span className="font-medium">{label}</span>
        )}
        <span className="text-sm text-ink-muted">
          Keeps the identifier and saves a new revision.{' '}
          {credentialKind === undefined
            ? `Up to ${assetUploadLimitsText}.`
            : 'Enter the complete new credential. Stored values are not shown.'}
        </span>
      </div>
      <div className="flex flex-col gap-2">
        {credentialKind !== undefined ? (
          <fieldset className="m-0 min-w-0 border-0 p-0" disabled={busy}>
            <CredentialAssetForm
              key={completed}
              kind={credentialKind}
              values={draft.values}
              fileName={draft.fileName}
              onValuesChange={(values, fileName) => {
                setOutcome(null)
                setDraft({ values, fileName, identity: {} })
              }}
            />
          </fieldset>
        ) : (
          <>
            <Input
              key={completed}
              id={fileId}
              type="file"
              disabled={busy}
              onChange={(event) => {
                const file = event.target.files?.[0]
                if (file === undefined) return
                setOutcome(null)
                void file.arrayBuffer().then((buffer) => {
                  setPicked({ name: file.name, bytes: new Uint8Array(buffer) })
                  if (contentType === '' && file.type !== '')
                    setContentType(file.type)
                })
              }}
            />
            <label className="text-sm text-ink-muted" htmlFor={mediaId}>
              Content type
            </label>
            <Input
              id={mediaId}
              className="font-mono"
              value={contentType}
              disabled={busy}
              onChange={(event) => setContentType(event.target.value)}
            />
            {picked === null ? null : (
              <p className="m-0 text-sm">
                {picked.name}, {picked.bytes.length.toLocaleString('en-GB')}{' '}
                bytes
              </p>
            )}
          </>
        )}
        {tooLarge ? (
          <p role="alert" className="m-0 text-sm">
            <StatusWord status="fail" /> {mebibytes(file.bytes.length)} exceeds
            the {limitMebibytes(limit)} MiB limit for this content.
          </p>
        ) : null}
        <div>
          <Button
            variant="secondary"
            disabled={
              busy || file === null || tooLarge || file.contentType === ''
            }
            onClick={replace}
          >
            {label}
          </Button>
        </div>
        {outcome === null ? null : outcome.ok ? (
          <p role="status" className="m-0 text-sm">
            <StatusWord status="ok" /> {outcome.text}
          </p>
        ) : (
          <p role="alert" className="m-0 text-sm">
            <StatusWord status="fail" /> {outcome.text}
          </p>
        )}
      </div>
    </section>
  )
}
