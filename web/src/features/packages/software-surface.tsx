import { downloadCSV } from '../../lib/download'

export { visibleCSV } from '../../lib/csv'

export function downloadVisibleCSV(filename: string, content: string) {
  downloadCSV(filename, content)
}
