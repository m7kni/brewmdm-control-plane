import type { MouseEventHandler } from 'react'

import { Button } from './button'

export type RefreshButtonProps = {
  readonly disabled?: boolean
  readonly onClick?: MouseEventHandler<HTMLElement>
}

function RefreshGlyph() {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      fill="none"
      height={14}
      viewBox="0 0 24 24"
      width={14}
      xmlns="http://www.w3.org/2000/svg"
    >
      <path
        d="M3 12a9 9 0 0 1 15-6.7L21 8"
        stroke="currentColor"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth={2}
      />
      <path
        d="M21 3v5h-5"
        stroke="currentColor"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth={2}
      />
      <path
        d="M21 12a9 9 0 0 1-15 6.7L3 16"
        stroke="currentColor"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth={2}
      />
      <path
        d="M3 21v-5h5"
        stroke="currentColor"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth={2}
      />
    </svg>
  )
}

export function RefreshButton({ disabled, onClick }: RefreshButtonProps) {
  return (
    <Button variant="ghost" size="sm" disabled={disabled} onClick={onClick}>
      <RefreshGlyph />
      Refresh
    </Button>
  )
}
