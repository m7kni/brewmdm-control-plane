import { useEffect, useId, useMemo, useState } from 'react'
import { Button, Field, Table, Timestamp } from '../../components'
import { httpsURL } from './package-catalogue-api'
import type {
  PackageCatalogueAPI,
  ReleaseSourceStatus,
} from './package-catalogue-api'

export function ReleaseSourceSection({
  api,
  itemId,
  reviewed,
  canChange,
  canStage,
  busy,
  refreshToken,
  checkToken,
  sessionIdentity,
  onStage,
  onSave,
  acceptFailure,
}: {
  readonly api: PackageCatalogueAPI
  readonly itemId: string
  readonly reviewed: boolean
  readonly canChange: boolean
  readonly canStage: boolean
  readonly busy: boolean
  readonly refreshToken: number
  readonly checkToken: unknown
  readonly sessionIdentity: object
  readonly onStage: () => void
  readonly onSave: (work: () => Promise<string>) => Promise<void>
  readonly acceptFailure: (error: unknown) => boolean
}) {
  const urlId = useId()
  const digestId = useId()
  const [url, setURL] = useState('')
  const [sha, setSHA] = useState('')
  const [retry, setRetry] = useState(0)
  const request = useMemo(
    () => ({
      api,
      itemId,
      sessionIdentity,
      refreshToken,
      checkToken,
      retry,
      acceptFailure,
    }),
    [
      api,
      itemId,
      sessionIdentity,
      refreshToken,
      checkToken,
      retry,
      acceptFailure,
    ],
  )
  const [result, setResult] = useState<{
    readonly request: typeof request
    readonly value: ReleaseSourceStatus | 'failed'
  } | null>(null)
  // Do not present the previous read as the result of a new refresh.
  const data = result?.request === request ? result.value : null
  useEffect(() => {
    let current = true
    void request.api.readReleaseSource(request.itemId).then(
      (value) => {
        if (current) setResult({ request, value })
      },
      (error: unknown) => {
        if (current && request.acceptFailure(error))
          setResult({ request, value: 'failed' })
      },
    )
    return () => {
      current = false
    }
  }, [request])

  const save = (source: string, digest?: string) => {
    void onSave(async () => {
      try {
        await api.setReleaseSource(itemId, source, digest)
        setURL('')
        setSHA('')
        return source
          ? 'Release source saved. No package was fetched.'
          : 'Release source cleared.'
      } finally {
        setRetry((n) => n + 1)
      }
    })
  }
  const expected = sha.trim().toLowerCase()
  const checks = data === null || data === 'failed' ? [] : data.checks
  const rows = checks.map((row, index) => {
    const previous = checks[index + 1]
    return {
      ...row,
      latest: index === 0,
      // Only compare adjacent metadata observations. A staged revision or
      // failed check cannot establish what the feed reported at its last read.
      unchanged:
        reviewed &&
        row.status === 'observed' &&
        row.revisionId === null &&
        previous?.status === 'observed' &&
        previous.revisionId === null &&
        row.sourceHost === previous.sourceHost &&
        row.version === previous.version,
    }
  })
  return (
    <section>
      <h3>Release check history</h3>
      {data === null ? (
        <p>Loading release checks…</p>
      ) : data === 'failed' ? (
        <>
          <p>Release source and history could not be read.</p>
          <Button variant="secondary" onClick={() => setRetry((n) => n + 1)}>
            Retry release history
          </Button>
        </>
      ) : (
        <>
          {!reviewed && (
            <>
              <p>
                {data.customHost === null
                  ? 'No custom release source is saved.'
                  : `Saved installer source: ${data.customHost}.`}
              </p>
              {data.customHost !== null && canStage && (
                <Button variant="secondary" disabled={busy} onClick={onStage}>
                  Stage from saved source
                </Button>
              )}
              {canChange && (
                <form
                  onSubmit={(event) => {
                    event.preventDefault()
                    if (
                      !busy &&
                      httpsURL(url.trim()) &&
                      (expected === '' || /^[0-9a-f]{64}$/.test(expected))
                    )
                      save(url.trim(), expected || undefined)
                  }}
                >
                  <Field
                    id={urlId}
                    label="Custom installer HTTPS URL"
                    hint="Save a public URL for future manual staging. Staging never approves a revision."
                  >
                    <input
                      value={url}
                      onChange={(event) => setURL(event.target.value)}
                    />
                  </Field>
                  <Field
                    id={digestId}
                    label="Expected package SHA-256 (optional)"
                  >
                    <input
                      value={sha}
                      onChange={(event) => setSHA(event.target.value)}
                    />
                  </Field>
                  <Button
                    type="submit"
                    disabled={
                      busy ||
                      !httpsURL(url.trim()) ||
                      (expected !== '' && !/^[0-9a-f]{64}$/.test(expected))
                    }
                  >
                    Save release source
                  </Button>
                  {data.customHost !== null && (
                    <Button
                      type="button"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => save('')}
                    >
                      Clear saved source
                    </Button>
                  )}
                </form>
              )}
            </>
          )}
          {rows.length === 0 ? (
            <p>No release checks have been recorded.</p>
          ) : (
            <>
              <p>These checks do not approve or promote revisions.</p>
              {rows[0].status === 'failed' && rows.length > 1 && (
                <p>Earlier checks do not confirm current availability.</p>
              )}
              <Table
                caption="Recent release checks"
                rows={rows}
                rowKey={(row) => row.id}
                columns={[
                  {
                    key: 'checkedAt',
                    header: 'Checked at',
                    primary: true,
                    render: (row) => (
                      <>
                        <Timestamp
                          value={{ kind: 'rfc3339', value: row.checkedAt }}
                        />
                        {row.latest && <> (Latest recorded check)</>}
                      </>
                    ),
                  },
                  {
                    key: 'sourceHost',
                    header: 'Source',
                    render: (row) => row.sourceHost,
                  },
                  {
                    key: 'trigger',
                    header: 'Trigger',
                    render: (row) =>
                      row.trigger === 'scheduled' ? 'Scheduled' : 'Manual',
                  },
                  {
                    key: 'version',
                    header: 'Reported version',
                    render: (row) =>
                      row.status === 'failed'
                        ? 'Not available'
                        : row.unchanged
                          ? `${row.version} (unchanged)`
                          : row.version,
                  },
                  {
                    key: 'status',
                    header: 'Result',
                    render: (row) => {
                      if (row.status === 'observed')
                        return row.revisionId === null
                          ? 'Installer not verified'
                          : `Verified revision ${row.revisionId}`
                      switch (row.reason) {
                        case 'source-address':
                          return 'Source address refused'
                        case 'unsupported':
                          return 'Source not supported'
                        default:
                          return 'Source did not return a usable release'
                      }
                    },
                  },
                ]}
              />
            </>
          )}
        </>
      )}
    </section>
  )
}
