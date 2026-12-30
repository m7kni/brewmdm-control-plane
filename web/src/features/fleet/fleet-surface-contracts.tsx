import { downloadCSV } from '../../lib/download'

export { visibleCSV as visiblePageCSV } from '../../lib/csv'

export function downloadVisiblePageCSV(filename: string, content: string) {
  downloadCSV(filename, content)
}
