import type { ReactNode } from 'react'

export type FactListItem = {
  /** Stable React key; defaults to the label when the label is a string. */
  readonly key?: string
  readonly label: ReactNode
  /** null or undefined means the source has not reported it; 0 is a value. */
  readonly value: ReactNode
}

export type FactListProps = {
  readonly label?: string
  readonly items: readonly FactListItem[]
  /** Text for a value the source has not reported. */
  readonly unavailable?: string
}

/** Definition list rendered as aligned label and value rows. */
export function FactList({
  label,
  items,
  unavailable = 'Not reported',
}: FactListProps) {
  return (
    <dl className="console-fact-list" aria-label={label}>
      {items.map((item, index) => (
        <div
          className="console-fact-list__row"
          key={
            item.key ?? (typeof item.label === 'string' ? item.label : index)
          }
        >
          <dt>{item.label}</dt>
          <dd>{item.value ?? unavailable}</dd>
        </div>
      ))}
    </dl>
  )
}
