import { TableTime } from './timestamp'
import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import { Link } from 'react-router'
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuTrigger,
  Table as PublishedTable,
  TableHeader,
  TableBody,
  TableRow,
  TableHead,
  TableCell,
  TableCaption,
} from '@m7kni/ui'
import { actionClassName } from './action-class-name'
import { Icon } from './icon'

export type TableSortDirection = 'ascending' | 'descending'

export type TableSort<SortKey extends string> = {
  readonly key: SortKey
  readonly direction: TableSortDirection
}

export type TableColumn<Row, SortKey extends string = keyof Row & string> = {
  readonly key: keyof Row & string
  readonly header: ReactNode
  readonly render: (row: Row) => ReactNode
  /** Supporting text and actions outside the primary link and its accessible name. */
  readonly renderSecondary?: (row: Row) => ReactNode
  readonly sortKey?: SortKey
  readonly initialDirection?: TableSortDirection
  /** Plain-text name for card rows and the column menu when header is a node. */
  readonly label?: string
  /** The row's identity: carries the row link, heads its card, never hides. */
  readonly primary?: boolean
  /** False keeps the column out of the column menu. */
  readonly hideable?: boolean
  /**
   * Hides the column on narrower table layouts. Card rows still show it, so
   * use it only for a fact the row's record page also shows.
   */
  readonly visibleFrom?: TableBreakpoint
}

/** tablet is 640 px and up, desktop is 1024 px and up. */
export type TableBreakpoint = 'tablet' | 'desktop'
export type TableDensity = 'comfortable' | 'dense'
/** cards turns each row into a labelled card under 640 px. */
export type TableLayout = 'scroll' | 'cards'

export type TableProps<Row, SortKey extends string = keyof Row & string> = {
  readonly caption: string
  readonly columns: readonly TableColumn<Row, SortKey>[]
  readonly rows: readonly Row[]
  readonly rowKey: (row: Row) => string
  readonly empty?: ReactNode
  readonly sort?: TableSort<SortKey> | null
  readonly onSortChange?: (sort: TableSort<SortKey>) => void
  readonly busy?: boolean
  /** Keeps the header visible while the table body scrolls. */
  readonly stickyHeader?: boolean
  readonly density?: TableDensity
  readonly layout?: TableLayout
  /**
   * Makes the whole row a link through the primary column, whose render must
   * not contain a link of its own. Controls in other cells stay clickable.
   */
  readonly rowHref?: (row: Row) => string | null | undefined
}

function columnLabel<Row, SortKey extends string>(
  column: TableColumn<Row, SortKey>,
): string {
  return (
    column.label ??
    (typeof column.header === 'string' ? column.header : column.key)
  )
}

function columnHideable<Row, SortKey extends string>(
  column: TableColumn<Row, SortKey>,
): boolean {
  return column.primary !== true && column.hideable !== false
}

/** The columns left after hiding, ignoring stale keys and keeping at least one. */
export function resolveColumnVisibility<Row, SortKey extends string>(
  columns: readonly TableColumn<Row, SortKey>[],
  hiddenKeys: readonly string[],
): readonly TableColumn<Row, SortKey>[] {
  const hidden = new Set(hiddenKeys)
  const visible = columns.filter(
    (column) => !columnHideable(column) || !hidden.has(column.key),
  )
  return visible.length > 0 ? visible : columns.slice(0, 1)
}

const columnStoragePrefix = 'brewmdm.table-columns.'

function readHiddenColumns(
  storageKey: string | undefined,
): readonly string[] | undefined {
  if (storageKey === undefined || typeof window === 'undefined')
    return undefined
  try {
    const stored: unknown = JSON.parse(
      window.localStorage.getItem(columnStoragePrefix + storageKey) ?? 'null',
    )
    return Array.isArray(stored)
      ? stored.filter((key): key is string => typeof key === 'string')
      : undefined
  } catch {
    return undefined
  }
}

export type ColumnVisibilityOption = {
  readonly key: string
  readonly label: string
  readonly visible: boolean
  readonly hideable: boolean
}

export type ColumnVisibility<Row, SortKey extends string> = {
  /** Pass these to Table. */
  readonly columns: readonly TableColumn<Row, SortKey>[]
  readonly options: readonly ColumnVisibilityOption[]
  readonly setVisible: (key: string, visible: boolean) => void
  readonly reset: () => void
}

/**
 * Column show and hide state. storageKey, constant for a table, keeps the
 * choice in this browser; only column keys are stored.
 */
export function useColumnVisibility<Row, SortKey extends string>(
  columns: readonly TableColumn<Row, SortKey>[],
  {
    storageKey,
    defaultHiddenKeys = [],
  }: {
    readonly storageKey?: string
    /** An explicit choice, including showing all columns, takes precedence. */
    readonly defaultHiddenKeys?: readonly (keyof Row & string)[]
  } = {},
): ColumnVisibility<Row, SortKey> {
  const [hiddenKeys, setHiddenKeys] = useState(
    () => readHiddenColumns(storageKey) ?? defaultHiddenKeys,
  )
  useEffect(() => {
    if (storageKey === undefined) return
    try {
      window.localStorage.setItem(
        columnStoragePrefix + storageKey,
        JSON.stringify(hiddenKeys),
      )
    } catch {
      // Storage can be unavailable; the choice still holds for this page.
    }
  }, [hiddenKeys, storageKey])
  const visibleColumns = useMemo(
    () => resolveColumnVisibility(columns, hiddenKeys),
    [columns, hiddenKeys],
  )
  const setVisible = useCallback((key: string, visible: boolean) => {
    setHiddenKeys((current) => {
      const others = current.filter((hidden) => hidden !== key)
      return visible ? others : [...others, key]
    })
  }, [])
  const reset = useCallback(
    () => setHiddenKeys(defaultHiddenKeys),
    [defaultHiddenKeys],
  )
  const options = useMemo(() => {
    const shown = new Set(visibleColumns.map((column) => column.key))
    return columns.map((column) => ({
      key: column.key,
      label: columnLabel(column),
      visible: shown.has(column.key),
      // The last visible column cannot be switched off.
      hideable:
        columnHideable(column) && !(shown.size === 1 && shown.has(column.key)),
    }))
  }, [columns, visibleColumns])
  return { columns: visibleColumns, options, setVisible, reset }
}

export type ColumnVisibilityMenuProps = {
  readonly options: readonly ColumnVisibilityOption[]
  readonly onChange: (key: string, visible: boolean) => void
}

export function ColumnVisibilityMenu({
  options,
  onChange,
}: ColumnVisibilityMenuProps) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger className={actionClassName({ variant: 'outline' })}>
        <Icon name="columns" size={16} />
        Columns
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {options.map((option) => (
          <DropdownMenuCheckboxItem
            key={option.key}
            checked={option.visible}
            disabled={!option.hideable}
            closeOnClick={false}
            onCheckedChange={(checked) => onChange(option.key, checked)}
          >
            {option.label}
          </DropdownMenuCheckboxItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

function columnClass<Row, SortKey extends string>(
  column: TableColumn<Row, SortKey>,
): string | undefined {
  const classes = [
    column.primary ? 'console-table__primary' : undefined,
    column.visibleFrom !== undefined && !column.primary
      ? `console-table__col--from-${column.visibleFrom}`
      : undefined,
  ].filter(Boolean)
  return classes.length > 0 ? classes.join(' ') : undefined
}

export function Table<
  Row extends object,
  SortKey extends string = keyof Row & string,
>({
  caption,
  columns,
  rows,
  rowKey,
  empty = 'No records to display.',
  sort = null,
  onSortChange,
  busy = false,
  stickyHeader = true,
  density = 'comfortable',
  layout = 'scroll',
  rowHref,
}: TableProps<Row, SortKey>) {
  if (rowHref !== undefined && !columns.some((column) => column.primary)) {
    throw new Error('Table rowHref needs a primary column to carry the link')
  }
  const cards = layout === 'cards'
  const wrapClass = [
    'ui-table-wrap',
    stickyHeader ? 'console-table--sticky' : undefined,
    density === 'dense' ? 'console-table--dense' : undefined,
    cards ? 'console-table--cards' : undefined,
    rowHref !== undefined ? 'console-table--row-link' : undefined,
  ]
    .filter(Boolean)
    .join(' ')
  const cellContent = (column: TableColumn<Row, SortKey>, row: Row) => {
    const content = column.render(row)
    const href = column.primary ? rowHref?.(row) : undefined
    const linked =
      href === undefined || href === null ? (
        content
      ) : (
        <Link className="console-table__row-link" to={href}>
          {content}
        </Link>
      )
    const value =
      column.renderSecondary === undefined ? (
        linked
      ) : (
        <>
          {linked}
          {column.renderSecondary(row)}
        </>
      )
    return cards ? <span className="console-table__value">{value}</span> : value
  }
  return (
    // The published Table container is the horizontal scroller and joins the
    // tab order only while it overflows; this named region adds no tab stop.
    <div
      className={wrapClass}
      role="region"
      aria-label={caption}
      aria-busy={busy || undefined}
    >
      <PublishedTable>
        <TableCaption>{caption}</TableCaption>
        <TableHeader>
          <TableRow>
            {columns.map((column) => {
              const direction =
                column.sortKey !== undefined && sort?.key === column.sortKey
                  ? sort.direction
                  : null
              const sortable =
                column.sortKey !== undefined && onSortChange !== undefined
              return (
                <TableHead
                  key={column.key}
                  scope="col"
                  className={columnClass(column)}
                  data-sortable={sortable || undefined}
                  aria-sort={direction ?? undefined}
                >
                  {sortable ? (
                    <button
                      className="ui-table__sort-button"
                      type="button"
                      onClick={() =>
                        onSortChange({
                          key: column.sortKey as SortKey,
                          direction:
                            direction === null
                              ? (column.initialDirection ?? 'ascending')
                              : direction === 'ascending'
                                ? 'descending'
                                : 'ascending',
                        })
                      }
                    >
                      {column.header}
                      {direction ? (
                        <Icon
                          name={
                            direction === 'ascending'
                              ? 'caret-up'
                              : 'caret-down'
                          }
                          size={15}
                        />
                      ) : null}
                    </button>
                  ) : (
                    column.header
                  )}
                </TableHead>
              )
            })}
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.length === 0 ? (
            <TableRow>
              <TableCell colSpan={columns.length}>{empty}</TableCell>
            </TableRow>
          ) : (
            rows.map((row) => (
              <TableRow key={rowKey(row)}>
                {columns.map((column) => (
                  <TableCell
                    key={column.key}
                    className={columnClass(column)}
                    data-label={cards ? columnLabel(column) : undefined}
                  >
                    <TableTime.Provider value>
                      {cellContent(column, row)}
                    </TableTime.Provider>
                  </TableCell>
                ))}
              </TableRow>
            ))
          )}
        </TableBody>
      </PublishedTable>
    </div>
  )
}
