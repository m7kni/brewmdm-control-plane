import type { ReactNode } from 'react'

import { Icon, type IconName } from './icon'

export type EmptyStateProps = {
  readonly title: string
  readonly description?: string
  readonly icon?: IconName
  readonly action?: ReactNode
}

export function EmptyState({
  icon = 'file-text',
  title,
  description,
  action,
}: EmptyStateProps) {
  return (
    <section className="ui-empty-state">
      <div className="ui-empty-state__icon">
        <Icon name={icon} size={28} />
      </div>
      <h3 className="ui-empty-state__title">{title}</h3>
      {description ? <p>{description}</p> : null}
      {action ? <div className="ui-empty-state__action">{action}</div> : null}
    </section>
  )
}
