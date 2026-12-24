type Cell = string | number | boolean | null | undefined

// Keep text inert even if the spreadsheet strips leading whitespace or
// invisible characters. A genuine negative number is still a number.
export function csvCell(value: Cell): string {
  const text = String(value ?? '')
  const guard =
    typeof value === 'string' &&
    /^[\s\p{Cc}\p{Cf}]*[=+@＝＋＠－\t\r\n-]/u.test(text)
  return `"${guard ? "'" : ''}${text.replaceAll('"', '""')}"`
}

export function visibleCSV(
  headers: readonly string[],
  rows: readonly (readonly Cell[])[],
): string {
  return `${[headers, ...rows]
    .map((row) => row.map(csvCell).join(','))
    .join('\r\n')}\r\n`
}
