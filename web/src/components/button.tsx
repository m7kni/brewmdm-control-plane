import { useId, type MouseEventHandler, type ReactNode } from 'react'
import { Link } from 'react-router'
import { Button as PublishedButton } from '@m7kni/ui'

import { actionClassName } from './action-class-name'
import { Icon, type IconName } from './icon'

export type ButtonProps = {
  readonly variant?:
    'primary' | 'secondary' | 'ghost' | 'destructive' | 'outline'
  readonly size?: 'sm' | 'md' | 'lg'
  readonly icon?: IconName
  readonly iconRight?: IconName
  readonly loading?: boolean
  readonly disabled?: boolean
  readonly disabledReason?: string
  readonly href?: string
  readonly type?: 'button' | 'submit' | 'reset'
  readonly fullWidth?: boolean
  readonly onClick?: MouseEventHandler<HTMLElement>
  readonly children?: ReactNode
  readonly 'aria-describedby'?: string
  /** Marks the one of a set that is on screen. */
  readonly 'aria-current'?: 'true'
}

const iconSizes = { sm: 14, md: 16, lg: 18 }

// The console's action names map onto the published design-system variants.
// A secondary action keeps its strong border, so it stays visible in Light mode.
const publishedVariants = {
  primary: 'default',
  secondary: 'outline',
  outline: 'outline',
  ghost: 'ghost',
  destructive: 'destructive',
} as const
const publishedSizes = { sm: 'sm', md: 'default', lg: 'lg' } as const

/**
 * The console action button. It renders the published design-system button, so
 * every caller shares one hover, focus and disabled treatment.
 */
export function Button({
  variant = 'primary',
  size = 'md',
  icon,
  iconRight,
  loading = false,
  href,
  type = 'button',
  fullWidth = false,
  disabled,
  disabledReason,
  onClick,
  children,
  'aria-describedby': describedBy,
  'aria-current': current,
}: ButtonProps) {
  const reasonId = useId()
  const inactive = disabled || loading
  const fullWidthStyle = fullWidth
    ? ({ display: 'flex', width: '100%' } as const)
    : undefined
  const content = (
    <>
      {loading || !icon ? null : <Icon name={icon} size={iconSizes[size]} />}
      {children}
      {iconRight ? <Icon name={iconRight} size={iconSizes[size]} /> : null}
    </>
  )

  if (href && !inactive) {
    const className = actionClassName({
      variant: publishedVariants[variant],
      size: publishedSizes[size],
    })
    if (href.startsWith('/') && !href.startsWith('//')) {
      return (
        <Link
          className={className}
          data-slot="button"
          style={fullWidthStyle}
          to={href}
          onClick={onClick}
          aria-describedby={describedBy}
        >
          {content}
        </Link>
      )
    }
    return (
      <a
        className={className}
        data-slot="button"
        style={fullWidthStyle}
        href={href}
        onClick={onClick}
        aria-describedby={describedBy}
      >
        {content}
      </a>
    )
  }

  return (
    <>
      <PublishedButton
        variant={publishedVariants[variant]}
        size={publishedSizes[size]}
        style={fullWidthStyle}
        busy={loading}
        disabled={disabled}
        aria-describedby={
          [describedBy, inactive && disabledReason ? reasonId : undefined]
            .filter(Boolean)
            .join(' ') || undefined
        }
        aria-current={current}
        type={type}
        onClick={onClick}
      >
        {content}
      </PublishedButton>
      {inactive && disabledReason ? (
        <span id={reasonId} className="ui-text-secondary">
          {disabledReason}
        </span>
      ) : null}
    </>
  )
}
