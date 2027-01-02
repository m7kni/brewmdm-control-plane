import { useState } from 'react'
import { Button } from '../../components'
import { deviceReference } from '../fleet-groups/group-model'
import { previewPage, type Page, type Preview } from '../mdm-cohorts/cohort-api'
import { countLabel } from '../mdm-cohorts/cohort-view'

// A stage lists the decisions saved by this preview. Group membership can
// change independently and is not the set of devices that will be approved.
export function RolloutStage({
  title,
  preview,
  devices,
  summary,
}: {
  readonly title: string
  readonly preview: Preview
  readonly devices: ReadonlyMap<string, string>
  readonly summary: string
}) {
  const [page, setPage] = useState<Page | null>(null)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)

  async function load() {
    if (busy || page?.complete) return
    setFailed(false)
    setBusy(true)
    try {
      const next = await previewPage(preview.id, page?.nextCursor)
      const items = [...(page?.items ?? []), ...next.items]
      if (
        next.total !== preview.total ||
        Date.parse(next.asOf) !== Date.parse(preview.asOf) ||
        next.complete !== (items.length === preview.total) ||
        items.length > preview.total ||
        (!next.complete &&
          (!next.items.length || next.nextCursor === page?.nextCursor))
      ) {
        setFailed(true)
        return
      }
      setPage({ ...next, items })
    } catch {
      setFailed(true)
    } finally {
      setBusy(false)
    }
  }

  const { excluded, unknown, conflicting } = preview.counts
  return (
    <div className="flex min-w-0 flex-col gap-2 rounded border border-border p-3">
      <strong>{summary}</strong>
      <span className="text-sm text-ink-muted">
        {excluded} excluded · {unknown} unknown · {conflicting} conflicting
      </span>
      <details
        onToggle={(event) => {
          if (event.currentTarget.open && page === null) void load()
        }}
      >
        <summary className="cursor-pointer ui-inline-link">{title}</summary>
        {page && (
          <>
            <p className="text-sm text-ink-muted">
              Showing {page.items.length} of {page.total} decisions.
            </p>
            <ul
              aria-label={title}
              className="m-0 max-h-72 list-none overflow-auto p-0 text-sm"
            >
              {page.items.map((item) => {
                const ref = deviceReference(devices, item.enrolmentId)
                return (
                  <li
                    key={item.deviceId}
                    className="border-t border-border py-2"
                  >
                    <strong>{ref.label}</strong> · {countLabel(item.class)}
                    <span className="block font-mono text-xs text-ink-muted">
                      Enrolment {item.enrolmentId}
                    </span>
                    {item.class !== 'included' &&
                      item.reasons.map((reason, i) => (
                        <span className="block text-ink-muted" key={i}>
                          {reason.detail}
                        </span>
                      ))}
                  </li>
                )
              })}
            </ul>
          </>
        )}
        {failed && (
          <p role="alert">
            Could not read the remaining devices. Try again or edit the plan to
            make a new preview.
          </p>
        )}
        {busy ? (
          <p role="status">Loading devices…</p>
        ) : failed || (page && !page.complete) ? (
          <Button
            variant="secondary"
            size="sm"
            type="button"
            onClick={() => void load()}
          >
            {failed ? 'Try again' : 'Load more'}
          </Button>
        ) : null}
      </details>
    </div>
  )
}
