import { cloneElement, useId, type ReactElement, type ReactNode } from 'react'
import { Label, StatusWord, type StatusWordStatus } from '@m7kni/ui'

// Presentation helpers for the Access route on design system v2. They compose
// published primitives and system tokens only; no component or token is
// recreated here, and none of them carries data or authority.

export const accessCopyClassName = 'm-0 text-sm text-ink-muted'

export const accessFormClassName =
  'grid min-w-0 grid-cols-[repeat(auto-fit,minmax(min(100%,16rem),1fr))] items-end gap-4'

export const accessActionsClassName = 'flex flex-wrap items-center gap-2'

export function AccessSection({
  eyebrow,
  title,
  actions,
  label,
  children,
}: {
  readonly eyebrow?: string
  readonly title: string
  readonly actions?: ReactNode
  readonly label?: string
  readonly children?: ReactNode
}) {
  return (
    <section
      aria-label={label}
      className="flex min-w-0 flex-col gap-4 border border-border bg-surface p-4"
      data-access-section=""
    >
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1">
          {eyebrow === undefined ? null : (
            <p className="m-0 font-mono text-2xs font-medium tracking-[var(--tracking-label)] text-ink-muted uppercase">
              {eyebrow}
            </p>
          )}
          <h2 className="m-0 text-lg font-semibold text-ink">{title}</h2>
        </div>
        {actions === undefined ? null : (
          <div className={accessActionsClassName}>{actions}</div>
        )}
      </header>
      {children}
    </section>
  )
}

type AccessFieldControlProps = {
  readonly id?: string
  readonly 'aria-describedby'?: string
  readonly 'aria-invalid'?: boolean | 'true' | 'false'
}

/** Label, control, hint and error wiring on the published Label. */
export function AccessField({
  id,
  label,
  hint,
  error,
  children,
}: {
  readonly id: string
  readonly label: string
  readonly hint?: string
  readonly error?: string
  readonly children: ReactElement<AccessFieldControlProps>
}) {
  const generatedId = useId()
  const hintId = hint ? `${generatedId}-hint` : undefined
  const errorId = error ? `${generatedId}-error` : undefined
  const describedBy =
    [children.props['aria-describedby'], hintId, errorId]
      .filter(Boolean)
      .join(' ') || undefined
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      {cloneElement(children, {
        id,
        'aria-describedby': describedBy,
        'aria-invalid': error ? true : children.props['aria-invalid'],
      })}
      {hint ? (
        <p className="m-0 text-sm text-ink-muted" id={hintId}>
          {hint}
        </p>
      ) : null}
      {error ? (
        <p className="m-0 text-sm text-status-fail" id={errorId}>
          {error}
        </p>
      ) : null}
    </div>
  )
}

export function AccessDetails({
  rows,
}: {
  readonly rows: readonly (readonly [string, ReactNode])[]
}) {
  return (
    <dl className="m-0 grid min-w-0 grid-cols-[minmax(0,max-content)_minmax(0,1fr)] gap-x-4 gap-y-2 text-md">
      {rows.map(([term, value]) => (
        <div className="contents" key={term}>
          <dt className="m-0 text-ink-muted">{term}</dt>
          <dd className="m-0 [overflow-wrap:anywhere] text-ink">{value}</dd>
        </div>
      ))}
    </dl>
  )
}

/** A mutation result: an alert when it failed, a status otherwise. */
export function AccessMessage({
  failed,
  children,
}: {
  readonly failed: boolean
  readonly children: ReactNode
}) {
  return (
    <p
      className={
        failed ? 'm-0 text-sm text-status-fail' : 'm-0 text-sm text-ink-soft'
      }
      role={failed ? 'alert' : 'status'}
    >
      {children}
    </p>
  )
}

export function AccessFact({
  title,
  description,
}: {
  readonly title: string
  readonly description: string
}) {
  return (
    <div className="flex flex-col gap-1">
      <p className="m-0 text-md font-semibold text-ink">{title}</p>
      <p className={accessCopyClassName}>{description}</p>
    </div>
  )
}

/** One closed status word plus the API's own state literal as its note. */
export function AccessStatus({
  status,
  note,
}: {
  readonly status: StatusWordStatus
  readonly note: string
}) {
  return <StatusWord status={status} note={note} />
}

export function userStatus(state: 'active' | 'disabled'): {
  readonly status: StatusWordStatus
  readonly note: string
} {
  // ASSUMPTIONS 43: disabled is deliberately not running, so RETIRED.
  return state === 'active'
    ? { status: 'ok', note: 'Active' }
    : { status: 'retired', note: 'Disabled' }
}

export function apiTokenStatus(revoked: boolean): {
  readonly status: StatusWordStatus
  readonly note: string
} {
  // A revoked token is deliberately out of service, so RETIRED, like a disabled person.
  return revoked
    ? { status: 'retired', note: 'Revoked' }
    : { status: 'ok', note: 'Active' }
}

export function authorisationStatus(
  state: 'active' | 'reserved' | 'consumed' | 'revoked' | 'expired',
): { readonly status: StatusWordStatus; readonly note: string } {
  // Screen 12 and ASSUMPTIONS 37/38: active OK, reserved QUEUED, and every
  // terminal state RETIRED, separated by its note.
  if (state === 'active') return { status: 'ok', note: state }
  if (state === 'reserved') return { status: 'queued', note: state }
  return { status: 'retired', note: state }
}
