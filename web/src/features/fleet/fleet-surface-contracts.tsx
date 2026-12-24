import { useState } from 'react'

import { Button } from '../../components'
import { downloadCSV } from '../../lib/download'

export function IdentifierCopy({
  label,
  value,
}: {
  readonly label: string
  readonly value: string
}) {
  const [copied, setCopied] = useState(false)

  async function copy() {
    if (typeof navigator === 'undefined' || navigator.clipboard === undefined)
      return
    await navigator.clipboard.writeText(value)
    setCopied(true)
  }

  return (
    <span className="ui-machine-value">
      <code>{value}</code>{' '}
      <Button
        variant="ghost"
        size="sm"
        onClick={() => void copy()}
        disabled={copied}
      >
        {copied ? `${label} copied` : `Copy ${label}`}
      </Button>
    </span>
  )
}

export { visibleCSV as visiblePageCSV } from '../../lib/csv'

export function downloadVisiblePageCSV(filename: string, content: string) {
  downloadCSV(filename, content)
}
