export type SpinnerProps = {
  readonly size?: 'sm' | 'md' | 'lg'
  readonly label?: string
}

export function Spinner({ size = 'md', label }: SpinnerProps) {
  return (
    <span aria-label={label ?? 'Loading'} className="ui-spinner" role="status">
      <span
        aria-hidden="true"
        className={`ui-spinner__ring ui-spinner--${size}`}
      />
      {label ? <span className="ui-spinner__label">{label}</span> : null}
    </span>
  )
}
