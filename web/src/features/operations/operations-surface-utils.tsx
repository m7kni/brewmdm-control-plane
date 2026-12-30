import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from '../fleet/fleet-surface-contracts'

export function downloadVisibleCSV(
  filename: string,
  headers: readonly string[],
  rows: readonly (readonly (string | number | null | undefined)[])[],
) {
  downloadVisiblePageCSV(filename, visiblePageCSV(headers, rows))
}
