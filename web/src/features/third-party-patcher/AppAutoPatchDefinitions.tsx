import { useId, useRef, useState } from 'react'
import { createOwnerApiClient, OwnerApiError } from '../../admin-api'
import { Button, Field, Panel, Table, Timestamp } from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import type {
  DefinitionsPackage,
  RefusalReason,
} from '../mdm-package-catalogue/package-catalogue-api'

const catalogue = createOwnerApiClient().packageCatalogue

const refusals: Record<RefusalReason, string> = {
  format:
    'it is not a flat installer package with a standard compressed payload',
  integrity: 'its contents do not match its signed table of contents',
  signature: 'its signature is missing or does not verify',
  trust: 'its signer is not a Developer ID Installer this server trusts',
  publisher: 'it is not signed by an approved publisher team for this package',
  identity:
    'its installer identity cannot be read, or it holds more than one component package',
  target:
    'it must install exactly the reviewed files, owned by root and wheel and writable only by root, with no scripts, apps or other files',
  size: 'it is larger than this server accepts',
  'declared-digest': 'the bytes received do not match the declared digest',
}

function failureText(error: unknown): string {
  if (error instanceof OwnerApiError) {
    if (error.status === 403)
      return 'This needs permission to change the catalogue. Nothing changed.'
    if (error.status === 409)
      return 'The package conflicts with one already recorded, or its review changed. Refresh and check the list.'
  }
  return 'Could not confirm the change. Refresh and check the list before you try again.'
}

/**
 * The signed package that puts the reviewed definition files on a Mac. Nothing
 * is sent to a Mac until one is approved and an assignment is recorded after it.
 */
export function AppAutoPatchDefinitions({
  canChange,
}: {
  readonly canChange: boolean
}) {
  const fileId = useId()
  const input = useRef<HTMLInputElement>(null)
  const [file, setFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{
    readonly text: string
    readonly failed: boolean
  } | null>(null)
  const { state, reload } = useConsoleQuery({
    key: 'app-auto-patch-definitions',
    load: () => catalogue.readDefinitions(),
  })
  const act = async (
    work: () => Promise<{ readonly text: string; readonly failed: boolean }>,
  ) => {
    setBusy(true)
    setMessage(null)
    try {
      setMessage(await work())
    } catch (error) {
      setMessage({ text: failureText(error), failed: true })
    } finally {
      setBusy(false)
      reload()
    }
  }
  const upload = (selected: File) =>
    act(async () => {
      const outcome = await catalogue.uploadDefinitions(selected)
      if ('kind' in outcome)
        return {
          text: `The server refused this package: ${refusals[outcome.reason]}. Nothing was stored.`,
          failed: true,
        }
      setFile(null)
      if (input.current !== null) input.current.value = ''
      return {
        text:
          outcome.approval === null
            ? `Package ${outcome.installerVersion} verified. Approve it before it can be sent.`
            : 'This package is already approved.',
        failed: false,
      }
    })
  const approve = (admitted: DefinitionsPackage) =>
    act(async () => {
      await catalogue.approveDefinitions(admitted)
      return {
        text: 'Package approved. Assignments recorded from now on use it. Record earlier assignments again.',
        failed: false,
      }
    })
  const definitions =
    state.status === 'ready' || state.status === 'partial' ? state.data : null

  return (
    <Panel as="div">
      <div className="flex flex-col gap-3">
        <h3>Definitions package</h3>
        <p>
          App Auto-Patch reads its update instructions from three reviewed
          files. Build them into a signed installer package and upload it here.
          Assignments send nothing until a package is approved.
        </p>
        {message === null ? null : (
          <p role={message.failed ? 'alert' : 'status'}>{message.text}</p>
        )}
        {definitions === null ? (
          state.status === 'loading' ? (
            <p>Reading definitions packages…</p>
          ) : (
            <p role="alert">
              Could not read definitions packages. Refresh to try again.
            </p>
          )
        ) : (
          <>
            {state.status === 'partial' ? (
              <p role="alert">
                Could not refresh. The packages below are the last known ones.
              </p>
            ) : null}
            <Table
              caption="Files the package must install"
              rows={definitions.files}
              rowKey={({ path }) => path}
              columns={[
                {
                  key: 'path',
                  header: 'Path',
                  render: ({ path }) => <code>{path}</code>,
                },
                {
                  key: 'size',
                  header: 'Bytes',
                  render: ({ size }) => size,
                },
                {
                  key: 'sha256',
                  header: 'SHA-256',
                  render: ({ sha256 }) => <code>{sha256}</code>,
                },
              ]}
            />
            <p>
              Take the files unchanged from <code>{definitions.source}</code>.
              Give them root and wheel ownership, make Installomator.sh
              executable, and add no scripts.
            </p>
            {!canChange ? null : definitions.admission.state ===
              'unavailable' ? (
              <p>This server cannot accept package uploads.</p>
            ) : (
              <form
                aria-label="Upload a definitions package"
                className="flex flex-col gap-2"
                onSubmit={(event) => {
                  event.preventDefault()
                  if (file !== null) void upload(file)
                }}
              >
                <Field
                  id={fileId}
                  label="Signed definitions package (.pkg)"
                  hint="The server checks the signature and every file before it stores the package."
                >
                  <input
                    ref={input}
                    type="file"
                    accept=".pkg,application/octet-stream"
                    disabled={busy}
                    onChange={(event) =>
                      setFile(event.target.files?.[0] ?? null)
                    }
                  />
                </Field>
                <div>
                  <Button type="submit" disabled={busy || file === null}>
                    Upload and verify
                  </Button>
                </div>
              </form>
            )}
            {definitions.packages.length === 0 ? (
              <p>No definitions package has been uploaded.</p>
            ) : (
              <Table
                caption="Definitions packages"
                rows={definitions.packages}
                rowKey={({ revisionId }) => revisionId}
                columns={[
                  {
                    key: 'installerVersion',
                    header: 'Package',
                    render: (row) =>
                      `${row.installerIdentifier} ${row.installerVersion}`,
                  },
                  {
                    key: 'publisherTeamId',
                    header: 'Publisher team',
                    render: (row) => row.publisherTeamId,
                  },
                  {
                    key: 'packageSha256',
                    header: 'SHA-256',
                    render: (row) => <code>{row.packageSha256}</code>,
                  },
                  {
                    key: 'admittedAt',
                    header: 'Uploaded',
                    render: (row) => (
                      <Timestamp
                        value={{ kind: 'rfc3339', value: row.admittedAt }}
                      />
                    ),
                  },
                  {
                    key: 'approval',
                    header: 'Approval',
                    render: (row) =>
                      !row.current ? (
                        'Does not match the current review'
                      ) : row.approval !== null ? (
                        <>
                          Approved{' '}
                          <Timestamp
                            value={{ kind: 'rfc3339', value: row.approval.at }}
                          />
                        </>
                      ) : canChange ? (
                        <Button
                          variant="secondary"
                          disabled={busy}
                          onClick={() => void approve(row)}
                        >
                          Approve package
                        </Button>
                      ) : (
                        'Awaiting approval'
                      ),
                  },
                ]}
              />
            )}
            {definitions.truncated ? (
              <p>Only the newest packages are shown.</p>
            ) : null}
          </>
        )}
      </div>
    </Panel>
  )
}
