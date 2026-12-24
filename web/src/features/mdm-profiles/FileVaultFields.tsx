import { Field } from '../../components'
import type { FileVaultEditorPayload } from './mdm-profiles-api'
import type {
  FileVaultEditorSchema,
  FileVaultInputKey,
  FileVaultValues,
} from './filevault-form'

export function FileVaultFields({
  schema,
  mode,
  values,
  disabled,
  onChange,
}: {
  readonly schema: FileVaultEditorSchema
  readonly mode: FileVaultEditorPayload['mode']
  readonly values: FileVaultValues
  readonly disabled: boolean
  readonly onChange: (
    key: FileVaultInputKey,
    value: string | number | boolean | undefined,
  ) => void
}) {
  return schema.fields
    .filter(
      (field) =>
        field.inputKey === 'location' ||
        mode === 'enforce' ||
        (!field.available && values[field.inputKey] !== undefined),
    )
    .map((field) => {
      const value = values[field.inputKey]
      return (
        <div key={field.inputKey}>
          <Field id={`filevault-${field.inputKey}`} label={field.title}>
            {field.valueType === 'boolean' ? (
              <input
                type="checkbox"
                checked={value === true}
                disabled={disabled || !field.available}
                onChange={(event) =>
                  onChange(field.inputKey, event.target.checked)
                }
              />
            ) : (
              <input
                type={field.valueType === 'integer' ? 'number' : 'text'}
                value={
                  typeof value === 'number' && Number.isNaN(value)
                    ? ''
                    : typeof value === 'string' || typeof value === 'number'
                      ? value
                      : ''
                }
                min={field.minimum}
                max={field.maximum}
                step={field.valueType === 'integer' ? 1 : undefined}
                maxLength={field.inputKey === 'location' ? 256 : undefined}
                required={field.required}
                disabled={disabled || !field.available}
                onChange={(event) =>
                  onChange(
                    field.inputKey,
                    field.valueType === 'integer'
                      ? event.target.value === ''
                        ? undefined
                        : Number(event.target.value)
                      : event.target.value,
                  )
                }
              />
            )}
          </Field>
          <p>{field.help}</p>
          {field.default !== undefined ? (
            <p>Apple default: {field.default}</p>
          ) : null}
          {!field.available ? <p>{field.reason}</p> : null}
        </div>
      )
    })
}
