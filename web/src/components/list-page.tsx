import { useState, type ReactNode } from 'react'

import { Button } from './button'
import { PageHeader, type PageHeaderProps } from './page-header'

export type ListPageCreate = {
  /** Toolbar button text, for example "New group". */
  readonly label: string
  readonly disabled?: boolean
  readonly disabledReason?: string
  /** Renders the CreateDialog. Keep draft state in the page. */
  readonly dialog: (state: {
    readonly open: boolean
    readonly close: () => void
  }) => ReactNode
}

/** Column, export and refresh controls at the end of a list toolbar. */
export function ListControls({ children }: { readonly children: ReactNode }) {
  return (
    <div
      className="console-list-page__controls"
      role="group"
      aria-label="List controls"
    >
      {children}
    </div>
  )
}

export type ListPageProps = PageHeaderProps & {
  /** Search and filter controls, normally a FilterBar. */
  readonly filters?: ReactNode
  /** Toolbar controls beside create, such as ColumnVisibilityMenu. */
  readonly toolbarActions?: ReactNode
  readonly create?: ListPageCreate
  /** The collection: a Table inside the page's query boundary. */
  readonly children: ReactNode
}

/**
 * Table-first list page. The toolbar stays outside the collection so filters
 * remain usable while the collection is loading, empty or failed.
 */
export function ListPage({
  filters,
  toolbarActions,
  create,
  children,
  ...header
}: ListPageProps) {
  const [creating, setCreating] = useState(false)
  const hasActions = toolbarActions !== undefined || create !== undefined
  return (
    <div className="console-page console-list-page">
      <PageHeader
        {...header}
        inlineActions
        titleDescription={
          typeof header.description === 'string'
            ? header.description
            : undefined
        }
        description={
          typeof header.description === 'string'
            ? undefined
            : header.description
        }
        about={
          typeof header.description === 'string' ? (
            <>
              <p>{header.description}</p>
              {header.about}
            </>
          ) : (
            header.about
          )
        }
      />
      {filters !== undefined || hasActions ? (
        <div className="console-list-page__toolbar">
          {filters === undefined ? null : (
            <div className="console-list-page__filters">{filters}</div>
          )}
          {hasActions ? (
            <div className="console-list-page__actions">
              {toolbarActions}
              {create === undefined ? null : (
                <Button
                  icon="plus"
                  disabled={create.disabled}
                  disabledReason={create.disabledReason}
                  onClick={() => setCreating(true)}
                >
                  {create.label}
                </Button>
              )}
            </div>
          ) : null}
        </div>
      ) : null}
      <div className="console-list-page__collection">{children}</div>
      {create?.dialog({ open: creating, close: () => setCreating(false) })}
    </div>
  )
}
