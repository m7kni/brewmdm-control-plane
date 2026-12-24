export type BrewfileRowKind = 'brew' | 'cask' | 'tap'

export interface BrewfileSourceRow {
  readonly line: number
  readonly kind: BrewfileRowKind
  readonly value: string
  readonly rowStart: number
  readonly rowEnd: number
  readonly kindStart: number
  readonly kindEnd: number
  readonly valueStart: number
  readonly valueEnd: number
}

export function parseBrewfileRows(
  source: string,
): readonly BrewfileSourceRow[] {
  const rows: BrewfileSourceRow[] = []
  const expression =
    /^([ \t]*)(brew|cask|tap)([ \t]+)(["'])([^"']*)\4([^\r\n]*)(\r?\n|$)/gm
  for (const match of source.matchAll(expression)) {
    const rowStart = match.index
    const kindStart = rowStart + match[1]!.length
    const valueStart = kindStart + match[2]!.length + match[3]!.length + 1
    rows.push({
      line: source.slice(0, rowStart).split(/\r?\n/).length,
      kind: match[2] as BrewfileRowKind,
      value: match[5]!,
      rowStart,
      rowEnd: rowStart + match[0].length,
      kindStart,
      kindEnd: kindStart + match[2]!.length,
      valueStart,
      valueEnd: valueStart + match[5]!.length,
    })
  }
  return rows
}

export function editBrewfileRow(
  source: string,
  row: BrewfileSourceRow,
  kind: BrewfileRowKind,
  value: string,
): string {
  if (kind === row.kind && value === row.value) return source
  return (
    source.slice(0, row.kindStart) +
    kind +
    source.slice(row.kindEnd, row.valueStart) +
    value +
    source.slice(row.valueEnd)
  )
}

export function removeBrewfileRow(
  source: string,
  row: BrewfileSourceRow,
): string {
  return source.slice(0, row.rowStart) + source.slice(row.rowEnd)
}

export function appendBrewfileRow(
  source: string,
  kind: BrewfileRowKind,
  value: string,
): string {
  const newline = source.includes('\r\n') ? '\r\n' : '\n'
  return `${source}${source === '' || source.endsWith('\n') ? '' : newline}${kind} "${value}"${newline}`
}
