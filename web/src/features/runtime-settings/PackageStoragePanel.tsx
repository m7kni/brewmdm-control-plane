import { useConnectorDraft } from './use-connector-draft'
import { useState, type FormEvent } from 'react'
import { Button, Field, Panel, QueryBoundary } from '../../components'
import { DocumentationLink } from '../../components/documentation-link'
import { packageStorageGuideHref } from '../../lib/runbook-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createPackageStorageApi,
  packageStorageSaveMessage,
  type PackageStorageView,
} from './runtime-settings-api'

const api = createPackageStorageApi()

export function PackageStoragePanel({ writable }: { writable: boolean }) {
  const [refresh, setRefresh] = useState(0)
  const reload = () => setRefresh((value) => value + 1)
  const query = useConsoleQuery({
    key: `package-storage-${refresh}`,
    load: (signal) => api.read(signal),
    missing: 'Package storage',
  })
  return (
    <Panel>
      <h2 id="package-storage" className="font-semibold">
        Storage configuration
      </h2>
      <p>
        <DocumentationLink href={packageStorageGuideHref}>
          How to choose package storage and move packages to a bucket
        </DocumentationLink>
      </p>
      <QueryBoundary
        state={query.state}
        subject="package storage"
        capability="governance.read"
        empty={{ when: () => false, view: null }}
        onRetry={reload}
      >
        {(view) => (
          <Storage
            key={view.revision}
            initial={view}
            writable={writable}
            reload={reload}
          />
        )}
      </QueryBoundary>
    </Panel>
  )
}

function Storage({
  initial,
  writable,
  reload,
}: {
  initial: PackageStorageView
  writable: boolean
  reload: () => void
}) {
  const [view, setView] = useState(initial)
  const [busy, setBusy] = useState(false)
  const draft = useConnectorDraft(busy)
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState('')
  async function act(
    operation: () => Promise<PackageStorageView>,
    form?: HTMLFormElement,
  ) {
    setBusy(true)
    setError('')
    try {
      const saved = await operation()
      setView(saved)
      if (saved.revision !== view.revision) {
        draft.clear()
      }
      form?.reset()
      setConfirming(false)
    } catch (failure) {
      setError(packageStorageSaveMessage(failure))
    } finally {
      setBusy(false)
    }
  }
  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    const value = (key: string) => String(data.get(key) ?? '').trim()
    void act(
      () =>
        api.save(view.revision, {
          endpoint: value('endpoint'),
          region: value('region'),
          bucket: value('bucket'),
          prefix: value('prefix'),
          accessKeyId: value('accessKeyId'),
          secretAccessKey: value('secretAccessKey'),
        }),
      form,
    )
  }
  return (
    <>
      <div className="flex min-w-0 flex-col gap-2">
        <p className="m-0 [overflow-wrap:anywhere]" role="status">
          {view.restartPending
            ? view.location === 'bucket'
              ? `Saved package storage: bucket ${view.bucket} at ${view.endpoint}.`
              : 'Saved package storage: server directories.'
            : view.location === 'bucket'
              ? `Packages are stored in the bucket ${view.bucket} at ${view.endpoint}.`
              : 'Packages are stored in the server’s package directories.'}
        </p>
        {view.restartPending ? (
          <p className="m-0 text-ink-muted">
            This change is saved but not in use. Copy the stored packages, then
            restart every node. The guide gives the order.
          </p>
        ) : null}
        {error ? (
          <p className="m-0 text-fail" role="alert">
            {error}
          </p>
        ) : null}
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" disabled={busy} onClick={reload}>
            {draft.dirty
              ? 'Discard edits and refresh'
              : 'Refresh package storage'}
          </Button>
        </div>
      </div>
      {writable ? (
        <>
          <form
            onChange={draft.onChange}
            onReset={draft.clear}
            className="flex min-w-0 flex-col gap-4"
            onSubmit={save}
            key={view.revision}
          >
            <p className="m-0 text-ink-muted">
              Use an S3-compatible bucket when nodes cannot share a directory.
              Saving writes, reads and deletes a test object first.
            </p>
            <fieldset disabled={busy} className="flex min-w-0 flex-col gap-4">
              <Field id="package-bucket-endpoint" label="Server address">
                <input
                  name="endpoint"
                  type="url"
                  required
                  placeholder="https://storage.example.com"
                  defaultValue={view.endpoint}
                />
              </Field>
              <Field id="package-bucket-region" label="Region">
                <input name="region" required defaultValue={view.region} />
              </Field>
              <Field id="package-bucket-name" label="Bucket">
                <input name="bucket" required defaultValue={view.bucket} />
              </Field>
              <Field id="package-bucket-prefix" label="Folder (optional)">
                <input name="prefix" defaultValue={view.prefix} />
              </Field>
              <Field id="package-bucket-key-id" label="Access key ID">
                <input
                  name="accessKeyId"
                  required
                  autoComplete="off"
                  defaultValue={view.accessKeyId}
                />
              </Field>
              <Field id="package-bucket-secret" label="New secret access key">
                <input
                  name="secretAccessKey"
                  type="password"
                  autoComplete="new-password"
                  required
                />
              </Field>
              <div className="flex flex-wrap gap-2">
                <Button type="submit" disabled={busy}>
                  Test and save bucket
                </Button>
                {draft.dirty ? (
                  <Button type="reset" variant="secondary">
                    Cancel edit
                  </Button>
                ) : null}
              </div>
            </fieldset>
          </form>
          {view.location === 'bucket' ? (
            <div className="flex min-w-0 flex-col gap-2 border-t border-border pt-4">
              {confirming ? (
                <p className="m-0">
                  After the restart, a package that is only in the bucket cannot
                  be downloaded until you upload it again. The bucket keeps its
                  packages.
                </p>
              ) : null}
              <div className="flex flex-wrap gap-2">
                {confirming ? (
                  <>
                    <Button
                      onClick={() =>
                        void act(() => api.save(view.revision, null))
                      }
                      disabled={busy}
                    >
                      Confirm use of directories
                    </Button>
                    <Button
                      variant="secondary"
                      onClick={() => setConfirming(false)}
                      disabled={busy}
                    >
                      Cancel
                    </Button>
                  </>
                ) : (
                  <Button
                    variant="secondary"
                    onClick={() => setConfirming(true)}
                    disabled={busy}
                  >
                    Return to package directories
                  </Button>
                )}
              </div>
            </div>
          ) : null}
        </>
      ) : null}
    </>
  )
}
