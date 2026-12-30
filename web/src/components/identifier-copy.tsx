import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Button, type ButtonProps } from './button'

export interface IdentifierCopyProps {
  readonly value: string
  readonly label: string
  readonly children?: ReactNode
  readonly variant?: ButtonProps['variant']
}

/** Show an identifier or its display label, and copy the underlying value. */
export function IdentifierCopy({
  value,
  label,
  children,
  variant = 'secondary',
}: IdentifierCopyProps) {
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
      <code>{children ?? value}</code>{' '}
      <Button
        type="button"
        variant={variant}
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
