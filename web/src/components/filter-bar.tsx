import type { CSSProperties, ReactNode } from 'react'
import { Button } from '@m7kni/ui'

export type FilterBarChip = {
  readonly key: string
  readonly label: string
  readonly onRemove?: () => void
}

export type FilterBarProps = {
  readonly label: string
  readonly children: ReactNode
  readonly activeFilters?: readonly FilterBarChip[]
  readonly onClear?: () => void
}

const controlsStyle: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  alignItems: 'end',
  gap: 'var(--space-3)',
}

const chipsStyle: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  alignItems: 'center',
  gap: 'var(--space-2)',
}

/**
 * Shared compact list-control pattern: controls update their URL-backed state
 * immediately, while active controls remain visible and individually removable.
 */
export function FilterBar({
  label,
  children,
  activeFilters = [],
  onClear,
}: FilterBarProps) {
  return (
    <section
      aria-label={label}
      style={{ display: 'grid', gap: 'var(--space-3)' }}
    >
      <div style={controlsStyle}>{children}</div>
      {activeFilters.length > 0 ? (
        <div aria-label="Active filters" style={chipsStyle}>
          {activeFilters.map((filter) =>
            filter.onRemove === undefined ? (
              <span className="ui-machine-value" key={filter.key}>
                {filter.label}
              </span>
            ) : (
              <Button
                key={filter.key}
                type="button"
                variant="outline"
                size="sm"
                onClick={filter.onRemove}
              >
                {filter.label} ×
              </Button>
            ),
          )}
          {onClear === undefined ? null : (
            <Button type="button" variant="outline" size="sm" onClick={onClear}>
              Clear filters
            </Button>
          )}
        </div>
      ) : null}
    </section>
  )
}
