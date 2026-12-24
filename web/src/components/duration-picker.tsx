import { NativeSelect } from '@m7kni/ui'
import { useState } from 'react'
import { humanDuration } from '../lib/timestamps'

export const durationUnits = {
  seconds: 1,
  minutes: 60,
  hours: 3600,
  days: 86400,
} as const
const units = durationUnits

/** Interpret the entered decimal exactly, including HTML-number exponents. */
export function exactSeconds(amount: string, factor: number): string | null {
  // Bound parsing and BigInt work, independently of the exponent's magnitude.
  if (amount.length > 4096) return null
  const match = /^([+-]?)(\d+(?:\.\d*)?|\.\d+)(?:[eE]([+-]?\d+))?$/.exec(amount)
  if (match === null) return null
  const mantissa = match[2]
  const point = mantissa.indexOf('.')
  const fractionLength = point < 0 ? 0 : mantissa.length - point - 1
  const digits = mantissa.replace('.', '')
  let seconds = BigInt(digits) * BigInt(factor)
  if (seconds === 0n) return '0'
  const scale = fractionLength - Number(match[3] ?? '0')
  if (!Number.isSafeInteger(scale)) return null
  if (scale > 0) {
    // A denominator larger than the numerator cannot yield nonzero integers.
    if (scale >= seconds.toString().length) return null
    const divisor = 10n ** BigInt(scale)
    if (seconds % divisor !== 0n) return null
    seconds /= divisor
  } else if (scale < 0) {
    // Safe integers have at most 16 decimal digits; never build giant powers.
    if (seconds.toString().length - scale > 16) return null
    seconds *= 10n ** BigInt(-scale)
  }
  if (seconds > BigInt(Number.MAX_SAFE_INTEGER)) return null
  return `${match[1] === '-' ? '-' : ''}${seconds}`
}

/** Display units do not change the integer-seconds API contract. */
export function DurationPicker({
  id,
  label,
  value,
  onChange,
  min = 1,
  max,
  disabled = false,
}: {
  readonly id: string
  readonly label: string
  readonly value: string
  readonly onChange: (seconds: string) => void
  readonly min?: number | null
  readonly max?: number
  readonly disabled?: boolean
}) {
  const [unit, setUnit] = useState<keyof typeof units>('seconds')
  const factor = units[unit]
  const seconds = Number(value)
  return (
    <fieldset disabled={disabled}>
      <legend>{label}</legend>
      <label htmlFor={id}>Duration amount</label>
      <input
        id={id}
        type="number"
        required
        min={min === null ? undefined : min / factor}
        max={max === undefined ? undefined : max / factor}
        step="any"
        value={value === '' ? '' : seconds / factor}
        onChange={(event) => {
          const amount = event.currentTarget.value
          const next = exactSeconds(amount, factor)
          event.currentTarget.setCustomValidity(
            amount.length > 4096
              ? 'Use a shorter decimal or scientific duration entry.'
              : amount !== '' && next === null
                ? 'Choose a whole number of seconds.'
                : '',
          )
          onChange(
            amount === '' ? '' : (next ?? String(Number(amount) * factor)),
          )
        }}
      />
      <label htmlFor={`${id}-unit`}>Duration unit</label>
      <NativeSelect
        id={`${id}-unit`}
        value={unit}
        onChange={(event) =>
          setUnit(event.currentTarget.value as keyof typeof units)
        }
      >
        {Object.keys(units).map((name) => (
          <option key={name} value={name}>
            {name}
          </option>
        ))}
      </NativeSelect>
      <p>
        {value === ''
          ? 'Enter a duration.'
          : `${humanDuration(seconds)} (${value} seconds)`}
      </p>
    </fieldset>
  )
}
