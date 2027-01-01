import { NativeSelect } from '@m7kni/ui'
import { Field } from '../../components'
import {
  isScriptRunAs,
  scriptRunAsChoices,
  type ScriptRunAs,
} from './managed-scripts-api'

export const chooseRunAsLabel = 'Choose who this script runs as'

/** What an administrator must know before trusting a signed-in user's script. */
export function SignedInUserNote() {
  return (
    <p role="note">
      <strong>This script waits until someone is signed in.</strong> That person
      cannot change it, but can stop it or alter its output, so its result is
      not proof.
    </p>
  )
}

/** Who a script runs as. An older script has no user until someone chooses. */
export function ScriptRunAsField({
  id,
  value,
  disabled,
  error,
  onChange,
}: {
  readonly id: string
  readonly value: ScriptRunAs | undefined
  readonly disabled: boolean
  readonly error?: string
  readonly onChange: (runAs: ScriptRunAs) => void
}) {
  return (
    <div>
      <Field
        id={id}
        label="Run as"
        error={error}
        hint="Root can change anything on the Mac. The signed-in user can change only what that person can."
      >
        <NativeSelect
          disabled={disabled}
          value={value ?? ''}
          onChange={(event) => {
            if (isScriptRunAs(event.target.value)) onChange(event.target.value)
          }}
        >
          {value === undefined ? (
            <option value="" disabled>
              {chooseRunAsLabel}
            </option>
          ) : null}
          {scriptRunAsChoices.map((choice) => (
            <option key={choice.value} value={choice.value}>
              {choice.label}
            </option>
          ))}
        </NativeSelect>
      </Field>
      {value === 'signed-in-user' ? <SignedInUserNote /> : null}
    </div>
  )
}
