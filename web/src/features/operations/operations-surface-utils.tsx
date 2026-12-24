import { Button } from '@m7kni/ui'
import { useState, type ReactNode } from 'react'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from '../fleet/fleet-surface-contracts'

export function CopyIdentifier({
  label,
  value,
  children,
}: {
  readonly label: string
  readonly value: string
  readonly children?: ReactNode
}) {
  const [copied, setCopied] = useState(false)
  return (
    <span>
      <code className="ui-machine-value">{children ?? value}</code>{' '}
      <Button
        variant="ghost"
        size="sm"
        onClick={() => {
          const clipboard = navigator.clipboard
          if (clipboard === undefined) return
          void clipboard.writeText(value).then(() => {
            setCopied(true)
            window.setTimeout(() => setCopied(false), 2_000)
          })
        }}
      >
        {copied ? 'Copied' : `Copy ${label}`}
      </Button>
    </span>
  )
}

export function downloadVisibleCSV(
  filename: string,
  headers: readonly string[],
  rows: readonly (readonly (string | number | null | undefined)[])[],
) {
  downloadVisiblePageCSV(filename, visiblePageCSV(headers, rows))
}
