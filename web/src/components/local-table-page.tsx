import { Button } from './button'
import { FilterBar } from './filter-bar'

// This is a rendering limit. Filters, totals and exports use all matching rows.
export const localPageSize = 50

export function tablePage(total: number, requested: string | null) {
  const page = Number(requested)
  const last = Math.max(1, Math.ceil(total / localPageSize))
  const current =
    Number.isSafeInteger(page) && page > 0 ? Math.min(page, last) : 1
  const start = (current - 1) * localPageSize
  return {
    current,
    last,
    start,
    end: Math.min(total, start + localPageSize),
    total,
  }
}

export function TablePageControls({
  page: { current, last, start, end, total },
  label,
  onChange,
}: {
  readonly page: ReturnType<typeof tablePage>
  readonly label: string
  readonly onChange: (page: number) => void
}) {
  if (last === 1) return null
  return (
    <FilterBar label={label}>
      <span>
        {start + 1}-{end} of {total}
      </span>
      <Button
        type="button"
        variant="secondary"
        size="sm"
        disabled={current === 1}
        onClick={() => onChange(current - 1)}
      >
        Previous page
      </Button>
      <Button
        type="button"
        variant="secondary"
        size="sm"
        disabled={current === last}
        onClick={() => onChange(current + 1)}
      >
        Next page
      </Button>
    </FilterBar>
  )
}
