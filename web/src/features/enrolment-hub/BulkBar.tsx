import type { ReactNode } from 'react'

import { Button } from '../../components'

/**
 * The action bar above a selectable list. Actions act on the checked rows and
 * stay disabled while none are checked.
 */
export function BulkBar({
  label,
  selected,
  noun,
  onClear,
  children,
}: {
  readonly label: string
  readonly selected: number
  readonly noun: { readonly one: string; readonly many: string }
  readonly onClear: () => void
  readonly children: ReactNode
}) {
  return (
    <div
      role="toolbar"
      aria-label={label}
      className="flex min-w-0 flex-wrap items-center gap-3"
    >
      <p className="m-0">
        {selected === 0
          ? `No ${noun.many} selected`
          : `${selected} ${selected === 1 ? noun.one : noun.many} selected`}
      </p>
      {children}
      <Button
        variant="outline"
        size="sm"
        disabled={selected === 0}
        onClick={onClear}
      >
        Clear selection
      </Button>
    </div>
  )
}

/** A row of list-level actions that open their own surface. */
export function ListActions({
  label,
  children,
}: {
  readonly label: string
  readonly children: ReactNode
}) {
  return (
    <div
      role="toolbar"
      aria-label={label}
      className="flex min-w-0 flex-wrap items-start gap-3"
    >
      {children}
    </div>
  )
}
