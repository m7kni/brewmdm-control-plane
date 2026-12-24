import type { CSSProperties, ReactNode } from 'react'

export type PanelProps = {
  readonly variant?: 'default' | 'raised' | 'inset' | 'flush'
  readonly padding?: string | number
  readonly as?: keyof React.JSX.IntrinsicElements
  readonly style?: CSSProperties
  readonly children?: ReactNode
}

export function Panel({
  variant = 'default',
  padding,
  as: Tag = 'section',
  style,
  children,
}: PanelProps) {
  return (
    <Tag
      className={`ui-panel ui-panel--${variant}`}
      style={{ ...(padding !== undefined ? { padding } : {}), ...style }}
    >
      {children}
    </Tag>
  )
}
