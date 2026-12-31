import { useId } from 'react'

export type Scope = 'fleet' | 'group' | 'device'

// A cleared picker stays incomplete. Only an explicit scope change can
// turn a targeted draft back into a fleet default.
export function FleetScope({
  scope,
  onChange,
  allowDevice = false,
  disabled,
}: {
  readonly scope: Scope
  readonly onChange: (value: Scope) => void
  readonly allowDevice?: boolean
  readonly disabled: boolean
}) {
  const name = useId()
  const choice = (value: Scope, label: string) => (
    <label className="flex items-center gap-2">
      <input
        type="radio"
        name={name}
        checked={scope === value}
        onChange={() => onChange(value)}
      />
      {label}
    </label>
  )
  return (
    <fieldset
      disabled={disabled}
      className="flex flex-wrap gap-3 border border-border p-3"
    >
      <legend className="px-1 text-sm font-semibold">Deployment scope</legend>
      {choice('fleet', 'Fleet default')}
      {choice('group', 'One saved group')}
      {allowDevice ? choice('device', 'One device') : null}
      <p className="m-0 w-full text-sm text-ink-muted" role="status">
        {scope === 'fleet'
          ? 'Applies to current and future devices where no more specific target takes precedence.'
          : scope === 'group'
            ? 'Choose a named group and review the exact revision. Clearing the group leaves the target incomplete.'
            : 'Only the selected device is targeted. Clearing it leaves the target incomplete.'}
      </p>
    </fieldset>
  )
}
