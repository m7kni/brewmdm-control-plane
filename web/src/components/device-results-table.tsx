import { useId, useState } from 'react'
import { Input } from '@m7kni/ui'
import { Button } from './button'
import { Field } from './field'
import { FilterBar } from './filter-bar'
import { Table, type TableProps } from './table'

const pageSize = 25

/** Only the rows on screen change. Totals and actions belong to the full result. */
export function DeviceResultsTable<Row extends object>({
  searchText,
  rows,
  ...table
}: TableProps<Row> & {
  readonly searchText: (row: Row) => string
}) {
  const id = useId()
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(0)
  if (rows.length <= pageSize) return <Table {...table} rows={rows} />
  const term = query.trim().toLowerCase()
  const matches =
    term === ''
      ? rows
      : rows.filter((row) => searchText(row).toLowerCase().includes(term))
  const last = Math.max(0, Math.ceil(matches.length / pageSize) - 1)
  const current = Math.min(page, last)
  const offset = current * pageSize
  const shown = matches.slice(offset, offset + pageSize)
  return (
    <>
      <FilterBar label={table.caption + ' controls'}>
        <Field id={id} label="Search results">
          <Input
            type="search"
            value={query}
            onChange={(event) => {
              setQuery(event.currentTarget.value)
              setPage(0)
            }}
            onKeyDown={(event) => {
              // The migration report can be inside the form that adds devices.
              if (event.key === 'Enter') event.preventDefault()
            }}
          />
        </Field>
        {matches.length > 0 ? (
          <span>
            {offset + 1}–{offset + shown.length} of {matches.length}
          </span>
        ) : null}
        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={current === 0}
          onClick={() => setPage(current - 1)}
        >
          Previous page
        </Button>
        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={current === last}
          onClick={() => setPage(current + 1)}
        >
          Next page
        </Button>
      </FilterBar>
      <Table {...table} rows={shown} empty="No results match your search." />
    </>
  )
}
