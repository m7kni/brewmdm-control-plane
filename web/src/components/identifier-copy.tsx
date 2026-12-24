import { useEffect, useRef, useState } from 'react'
import { Button } from './button'

export interface IdentifierCopyProps {
  readonly value: string
  readonly label: string
}

export function IdentifierCopy({ value, label }: IdentifierCopyProps) {
  const [copied, setCopied] = useState(false)
  const resetTimer = useRef<number | null>(null)

  useEffect(
    () => () => {
      if (resetTimer.current !== null) window.clearTimeout(resetTimer.current)
    },
    [],
  )

  return (
    <span className="ui-machine-value">
      {value}{' '}
      <Button
        type="button"
        variant="secondary"
        size="sm"
        onClick={() => {
          const clipboard = navigator.clipboard
          if (clipboard === undefined) return
          void clipboard.writeText(value).then(
            () => {
              setCopied(true)
              if (resetTimer.current !== null)
                window.clearTimeout(resetTimer.current)
              resetTimer.current = window.setTimeout(() => {
                setCopied(false)
                resetTimer.current = null
              }, 1500)
            },
            () => setCopied(false),
          )
        }}
      >
        {copied ? 'Copied' : `Copy ${label}`}
      </Button>
    </span>
  )
}
