import { useState } from 'react'

import { Button } from '../../components'
import { downloadCSV } from '../../lib/download'

export function CopyableIdentifier({
  value,
  label = 'identifier',
}: {
  readonly value: string
  readonly label?: string
}) {
  const [copied, setCopied] = useState(false)
  return (
    <span className="ui-machine-value">
      {value}{' '}
      <Button
        variant="secondary"
        size="sm"
        onClick={() => {
          const clipboard = navigator.clipboard
          if (clipboard === undefined) return
          void clipboard.writeText(value).then(() => {
            setCopied(true)
            window.setTimeout(() => setCopied(false), 1500)
          })
        }}
      >
        {copied ? 'Copied' : `Copy ${label}`}
      </Button>
    </span>
  )
}

export { visibleCSV } from '../../lib/csv'

export function downloadVisibleCSV(filename: string, content: string) {
  downloadCSV(filename, content)
}
