import { useContext, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Popover, PopoverContent, PopoverTrigger } from '@m7kni/ui'

import { actionClassName } from './action-class-name'
import { Icon } from './icon'
import { PageHeaderSlot } from './page-header-slot'

export type PageHeaderProps = {
  /** Section name above the title. */
  readonly eyebrow?: ReactNode
  /** The page's only h1. */
  readonly title: ReactNode
  readonly inlineActions?: boolean
  readonly titleDescription?: string
  /** A short state word beside the title, outside the heading itself. */
  readonly titleAside?: ReactNode
  /** One subtitle line. Longer explanation belongs in `about`. */
  readonly description?: ReactNode
  /** Explanation behind an info popover beside the title. */
  readonly about?: ReactNode
  readonly actions?: ReactNode
}

export function PageHeader({
  eyebrow,
  title,
  titleAside,
  description,
  about,
  actions,
  inlineActions = false,
  titleDescription,
}: PageHeaderProps) {
  const slot = useContext(PageHeaderSlot)
  // On a section tab destination the shell names the section and the tab, so a
  // text eyebrow would only move the tabs. A back link there, like the action
  // buttons, goes below them.
  const tabbed = slot !== null && slot.target !== undefined
  const showEyebrow = eyebrow !== undefined && !tabbed
  const backLink = tabbed && typeof eyebrow !== 'string' ? eyebrow : undefined
  const buttons =
    actions === undefined && backLink === undefined ? null : (
      <div className="console-page-header__actions">
        {backLink}
        {actions}
      </div>
    )
  const header = (
    <header className="console-page-header" ref={slot?.onHeader}>
      <div className="console-page-header__text">
        {showEyebrow ? (
          <p className="console-page-header__eyebrow">{eyebrow}</p>
        ) : null}
        <div className="console-page-header__title-row">
          <h1
            aria-description={titleDescription}
            className="console-page-header__title"
          >
            {title}
          </h1>
          {titleAside}
          {about === undefined ? null : (
            <Popover>
              <PopoverTrigger
                className={actionClassName({
                  variant: 'ghost',
                  size: 'icon-sm',
                })}
                aria-label="About this page"
              >
                <Icon name="info" size={16} />
              </PopoverTrigger>
              <PopoverContent align="start">{about}</PopoverContent>
            </Popover>
          )}
        </div>
        {description === undefined ? null : (
          <p className="console-page-header__description">{description}</p>
        )}
      </div>
      {tabbed && !inlineActions ? null : buttons}
    </header>
  )
  if (!tabbed) return header
  return (
    <>
      {slot.target ? createPortal(header, slot.target) : null}
      {!inlineActions && slot.actionsTarget && buttons
        ? createPortal(buttons, slot.actionsTarget)
        : null}
    </>
  )
}
