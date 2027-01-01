import { useState, type ReactNode } from 'react'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@m7kni/ui'
import { actionClassName } from './action-class-name'

export function IdentifierMenu({
  subject,
  ids,
  children,
}: {
  readonly subject: string
  readonly children?: ReactNode
  readonly ids: readonly { label: string; value: string }[]
}) {
  const [status, setStatus] = useState('')
  const copy = async (label: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value)
      setStatus(label + ' copied')
    } catch {
      setStatus('Could not copy ' + label)
    }
  }
  if (!ids.length) return null
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger
          aria-label={subject + ' actions'}
          title={
            children
              ? subject + ' actions'
              : ids.map((id) => 'Copy ' + id.label).join(', ')
          }
          className={actionClassName({
            variant: 'ghost',
            size: 'icon-sm',
            className: 'console-identifier-trigger',
          })}
        >
          ⋯
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {children}
          {ids.map(({ label, value }) => (
            <DropdownMenuItem
              key={label}
              onClick={() => void copy(label, value)}
            >
              Copy {label}
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      <span role="status" className="sr-only">
        {status}
      </span>
    </>
  )
}
