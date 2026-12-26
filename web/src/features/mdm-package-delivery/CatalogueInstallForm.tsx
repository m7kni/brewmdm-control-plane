import { NativeSelect } from '@m7kni/ui'
import { useId, useState } from 'react'
import {
  Button,
  DataErrorState,
  DataLoadingState,
  Field,
} from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import type { PackageCatalogueAPI } from '../mdm-package-catalogue/package-catalogue-api'

export interface CatalogueSelection {
  readonly itemId: string
  readonly title: string
  readonly revisionId?: string
  readonly revisionLabel: string
}

export interface CatalogueUninstall {
  readonly itemId: string
  readonly title: string
}

type CatalogueRead = Pick<PackageCatalogueAPI, 'read' | 'readItem'>

export function CatalogueInstallForm({
  api,
  busy,
  onReview,
  onUninstall,
}: {
  readonly api: CatalogueRead
  readonly busy: boolean
  /** Absent when this person may not install from the catalogue. */
  readonly onReview?: (selection: CatalogueSelection) => void
  /** Absent when this person may not uninstall. */
  readonly onUninstall?: (item: CatalogueUninstall) => void
}) {
  const id = useId()
  const [itemId, setItemId] = useState('')
  const { state, reload } = useConsoleQuery({
    key: 'install-catalogue',
    load: () => api.read(),
  })
  const catalogue = state.status === 'ready' ? state.data : null
  const eligible =
    catalogue?.items.filter((item) => item.retiredAt === null) ?? []
  const selectedItem = eligible.find((item) => item.id === itemId)
  const heading =
    onReview !== undefined
      ? 'Install from catalogue'
      : 'Uninstall from catalogue'
  return (
    <section aria-label={heading}>
      <h3>{heading}</h3>
      {state.status === 'loading' ? (
        <DataLoadingState label="Loading signed package catalogue" rows={1} />
      ) : catalogue === null ? (
        <DataErrorState
          subject="signed package catalogue"
          unchanged="No package can be selected until it loads."
          action={
            <Button variant="secondary" onClick={reload}>
              Retry catalogue
            </Button>
          }
        />
      ) : eligible.length === 0 ? (
        <p>No signed catalogue titles are eligible for a new install.</p>
      ) : (
        <>
          <Field id={`${id}-item`} label="Catalogue title">
            <NativeSelect
              value={selectedItem?.id ?? ''}
              disabled={busy}
              onChange={(event) => setItemId(event.target.value)}
            >
              <option value="">Choose a title</option>
              {eligible.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.displayName}
                </option>
              ))}
            </NativeSelect>
          </Field>
          {catalogue.truncated && (
            <p>Only the first page of catalogue titles is shown.</p>
          )}
          {selectedItem !== undefined && (
            <RevisionForm
              key={itemId}
              api={api}
              itemId={itemId}
              busy={busy}
              onReview={onReview}
              onUninstall={onUninstall}
            />
          )}
        </>
      )}
    </section>
  )
}

function RevisionForm({
  api,
  itemId,
  busy,
  onReview,
  onUninstall,
}: {
  readonly api: CatalogueRead
  readonly itemId: string
  readonly busy: boolean
  readonly onReview?: (selection: CatalogueSelection) => void
  readonly onUninstall?: (item: CatalogueUninstall) => void
}) {
  const id = useId()
  const [before, setBefore] = useState<number>()
  const [selected, setSelected] = useState('')
  const { state, reload } = useConsoleQuery({
    key: `${itemId}:${before ?? ''}`,
    load: () => api.readItem(itemId, before),
  })
  if (state.status === 'loading')
    return <DataLoadingState label="Loading package revisions" rows={1} />
  if (state.status !== 'ready')
    return (
      <DataErrorState
        subject="package revisions"
        unchanged="No revision can be selected until they load."
        action={
          <Button variant="secondary" onClick={reload}>
            Retry revisions
          </Button>
        }
      />
    )

  const { item, revisions, nextRevisionsBefore, scripts } = state.data
  if (item.retiredAt !== null)
    return (
      <p>
        This catalogue title is retired and is not eligible for a new install.
      </p>
    )
  const approved = revisions.filter(
    (revision) => revision.approval !== null && revision.retiredAt === null,
  )
  const active = item.activeRevision
  const revision = approved.find(({ id }) => id === selected)
  const selection: CatalogueSelection | null =
    selected === 'latest' && active !== null
      ? {
          itemId,
          title: item.displayName,
          revisionLabel: 'Latest approved (promoted at queue time)',
        }
      : revision === undefined
        ? null
        : {
            itemId,
            title: item.displayName,
            revisionId: revision.id,
            revisionLabel: `Revision ${revision.number} (${revision.targetVersion})`,
          }
  const page = (next?: number) => {
    setSelected('')
    setBefore(next)
  }
  const hasUninstallScript = Boolean(scripts?.uninstall)
  return (
    <form
      aria-label={
        onReview !== undefined
          ? 'Choose a catalogue revision'
          : 'Uninstall from catalogue'
      }
      onSubmit={(event) => {
        event.preventDefault()
        if (!busy && onReview !== undefined && selection !== null)
          onReview(selection)
      }}
    >
      {onReview !== undefined ? (
        <>
          {active === null && approved.length === 0 ? (
            <p>No approved revisions on this page.</p>
          ) : (
            <Field id={`${id}-revision`} label="Approved revision">
              <NativeSelect
                value={selection === null ? '' : selected}
                disabled={busy}
                onChange={(event) => setSelected(event.target.value)}
              >
                <option value="">Choose a revision</option>
                {active !== null && (
                  <option value="latest">
                    Latest approved (currently promoted: {active.targetVersion})
                  </option>
                )}
                {approved.map((rev) => (
                  <option key={rev.id} value={rev.id}>
                    Revision {rev.number} ({rev.targetVersion})
                  </option>
                ))}
              </NativeSelect>
            </Field>
          )}
          {before !== undefined && (
            <Button variant="secondary" disabled={busy} onClick={() => page()}>
              Newest revisions
            </Button>
          )}
          {nextRevisionsBefore !== null && (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => page(nextRevisionsBefore)}
            >
              Older revisions
            </Button>
          )}
        </>
      ) : !hasUninstallScript ? (
        <p>This catalogue title has no uninstall script attached.</p>
      ) : null}
      <CatalogueRevisionActions
        busy={busy}
        canReview={onReview !== undefined}
        selectionReady={selection !== null}
        canUninstall={onUninstall !== undefined && hasUninstallScript}
        onUninstall={() => onUninstall?.({ itemId, title: item.displayName })}
      />
    </form>
  )
}

export function CatalogueRevisionActions({
  busy,
  canReview,
  selectionReady,
  canUninstall,
  onUninstall,
}: {
  readonly busy: boolean
  readonly canReview: boolean
  readonly selectionReady: boolean
  readonly canUninstall: boolean
  readonly onUninstall: () => void
}) {
  return (
    <>
      {canReview ? (
        <Button type="submit" disabled={busy || !selectionReady}>
          Review catalogue install
        </Button>
      ) : null}
      {canUninstall ? (
        <Button variant="secondary" disabled={busy} onClick={onUninstall}>
          Uninstall
        </Button>
      ) : null}
    </>
  )
}
