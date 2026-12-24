// A poll re-reads only the first page. While the list has never been extended
// past that page, the refreshed page is the whole truth and replaces the rows,
// so a row that left the query (an operation that finished under an active
// filter) disappears. Once later pages were appended, a row absent from the
// first page may simply belong to a later page, so it is retained. When the
// refreshed page is the final word (`settled`, for example an operation that
// reached a terminal state, after which polling stops), retained rows would
// stay stale for good, so the refreshed first page replaces them as well.
export function mergePolledFirstPage<T>(
  loaded: readonly T[],
  firstPage: readonly T[],
  keyOf: (item: T) => string,
  extended: boolean,
  settled = false,
): { items: readonly T[]; keepCursor: boolean } {
  if (!extended || settled) return { items: firstPage, keepCursor: false }
  const keys = new Set(firstPage.map(keyOf))
  const retained = loaded.filter((item) => !keys.has(keyOf(item)))
  return { items: [...firstPage, ...retained], keepCursor: retained.length > 0 }
}
