import { useCallback, useEffect, useRef, useState } from 'react'

import { Icon, type IconName } from './icon'

// Adoption rule: Toast is reserved for transient feedback after a user action
// (for example, copying a support identifier). Load failures remain in the
// durable ErrorState so their cause and retry/permission semantics stay visible.

export type ToastProps = {
  readonly type?: 'success' | 'error' | 'warning' | 'info'
  readonly title: string
  readonly message?: string
  readonly onDismiss?: () => void
}

const toastIcons: Record<NonNullable<ToastProps['type']>, IconName> = {
  success: 'circle-check-big',
  error: 'circle-x',
  warning: 'triangle-alert',
  info: 'info',
}

export function Toast({
  type = 'info',
  title,
  message,
  onDismiss,
}: ToastProps) {
  const [dismissed, setDismissed] = useState(false)
  const dismissedRef = useRef(false)
  const onDismissRef = useRef(onDismiss)
  useEffect(() => {
    onDismissRef.current = onDismiss
  }, [onDismiss])

  const dismiss = useCallback(() => {
    if (dismissedRef.current) return
    dismissedRef.current = true
    setDismissed(true)
    onDismissRef.current?.()
  }, [])

  useEffect(() => {
    dismissedRef.current = false
    setDismissed(false)
    if (type === 'error') return
    const timeout = window.setTimeout(dismiss, 5_000)
    return () => window.clearTimeout(timeout)
  }, [dismiss, message, title, type])

  if (dismissed) return null

  return (
    <section className={`ui-toast ui-toast--${type}`} role="alert">
      <div className="ui-toast__body">
        <span className="ui-toast__icon">
          <Icon name={toastIcons[type]} size={20} />
        </span>
        <div className="ui-toast__copy">
          <strong className="ui-toast__title">{title}</strong>
          {message ? <p className="ui-toast__message">{message}</p> : null}
        </div>
        <button
          className="ui-toast__dismiss"
          type="button"
          onClick={dismiss}
          aria-label="Dismiss notification"
        >
          <Icon name="x" size={16} />
        </button>
      </div>
      {type === 'error' ? null : (
        <div className="ui-toast__countdown">
          <div className="ui-toast__countdown-progress" />
        </div>
      )}
    </section>
  )
}
