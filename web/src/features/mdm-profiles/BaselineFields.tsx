import { NativeSelect } from '@m7kni/ui'
import { useState } from 'react'
import { Button, Field } from '../../components'
import {
  baselineChildren,
  baselineFieldUnavailable,
  baselineObject,
  baselineUpdate,
  type BaselineDescriptor,
  type BaselineField,
  type BaselinePayload,
} from './baseline-form'

interface Props {
  readonly descriptor: BaselineDescriptor
  readonly path?: string
  readonly prefix: string
  readonly payload: BaselinePayload
  readonly disabled: boolean
  readonly onChange: (payload: BaselinePayload) => void
}
export function BaselineFields({
  descriptor,
  path = '',
  prefix,
  payload,
  disabled,
  onChange,
}: Props) {
  return baselineChildren(descriptor, path).map((field) => (
    <BaselineFieldInput
      key={field.path}
      descriptor={descriptor}
      field={field}
      prefix={`${prefix}-${field.wireKey}`}
      value={payload[field.wireKey]}
      disabled={disabled}
      onChange={(value) =>
        onChange(baselineUpdate(payload, field.wireKey, value))
      }
    />
  ))
}
interface InputProps {
  readonly descriptor: BaselineDescriptor
  readonly field: BaselineField
  readonly prefix: string
  readonly value: unknown
  readonly disabled: boolean
  readonly onChange: (value: unknown) => void
}
function BaselineFieldInput({
  descriptor,
  field,
  prefix,
  value,
  disabled,
  onChange,
}: InputProps) {
  const children = baselineChildren(descriptor, field.path)
  const rule = field.support.find((support) => support.OS === 'macOS')
  const hint = `${field.help}${rule ? ` macOS ${rule.Introduced}+; enrolment: ${rule.AllowedEnrollments?.join(', ') ?? 'server-qualified'}; scope: ${rule.AllowedScopes?.join(', ') ?? 'server-qualified'}.` : ''}`
  const unavailable = baselineFieldUnavailable(descriptor, field)
  // Do not offer a prohibited authentication mode, or replace a saved one with
  // a fallback. Retain it as read-only rather than misrepresenting the value.
  const retainedAuthentication =
    field.path === 'PlatformSSO.AuthenticationMethod' &&
    value === 'UserSecureEnclaveKey'
  if (unavailable || retainedAuthentication)
    return (
      <div>
        <p>{field.title}: authoring unavailable.</p>
        {value !== undefined && (
          <p>Saved value retained unchanged (read-only).</p>
        )}
      </div>
    )
  if (field.valueType === 'dictionary' || field.valueType === 'array') {
    const rows: readonly unknown[] = Array.isArray(value) ? value : []
    return (
      <fieldset disabled={disabled}>
        <legend>
          {field.title}
          {field.required ? ' (required)' : ''}
        </legend>
        <p>{hint}</p>
        {value === undefined ? (
          <Button
            variant="secondary"
            onClick={() =>
              onChange(
                field.valueType === 'array'
                  ? [children[0]?.valueType === 'dictionary' ? {} : '']
                  : {},
              )
            }
          >
            Configure {field.title}
          </Button>
        ) : (
          <>
            {field.valueType === 'dictionary' ? (
              children[0]?.wireKey === 'ANY' ? (
                <LocalizedDescriptions
                  prefix={prefix}
                  payload={baselineObject(value)}
                  disabled={disabled}
                  onChange={onChange}
                />
              ) : (
                <BaselineFields
                  descriptor={descriptor}
                  path={field.path}
                  prefix={prefix}
                  payload={baselineObject(value)}
                  disabled={disabled}
                  onChange={onChange}
                />
              )
            ) : (
              <>
                {rows.map((row, index) => (
                  <fieldset key={index}>
                    <legend>
                      {children[0]?.title ?? 'Item'} {index + 1}
                    </legend>
                    {children[0] && (
                      <BaselineFieldInput
                        descriptor={descriptor}
                        field={children[0]}
                        prefix={`${prefix}-${index}`}
                        value={row}
                        disabled={disabled}
                        onChange={(next) =>
                          onChange(
                            rows.map((current, position) =>
                              position === index ? next : current,
                            ),
                          )
                        }
                      />
                    )}
                    <Button
                      variant="secondary"
                      onClick={() =>
                        onChange(
                          rows.filter((_, position) => position !== index),
                        )
                      }
                    >
                      Remove item {index + 1}
                    </Button>
                  </fieldset>
                ))}
                <Button
                  variant="secondary"
                  onClick={() =>
                    onChange([
                      ...rows,
                      children[0]?.valueType === 'dictionary' ? {} : '',
                    ])
                  }
                >
                  Add {field.title} item
                </Button>
              </>
            )}
            <Button variant="secondary" onClick={() => onChange(undefined)}>
              Omit {field.title}
            </Button>
          </>
        )}
      </fieldset>
    )
  }
  return (
    <Field
      id={prefix}
      label={`${field.title}${field.required ? ' (required)' : ''}`}
      hint={hint}
    >
      {field.valueType === 'boolean' || field.range ? (
        <NativeSelect
          disabled={disabled}
          value={value === undefined ? '' : String(value)}
          onChange={(event) =>
            onChange(
              event.target.value === ''
                ? undefined
                : field.valueType === 'boolean'
                  ? event.target.value === 'true'
                  : field.valueType === 'integer'
                    ? Number(event.target.value)
                    : event.target.value,
            )
          }
        >
          <option value="">
            Not specified
            {field.default ? ` (Apple default: ${field.default})` : ''}
          </option>
          {(field.range ?? ['true', 'false'])
            .filter(
              (option) =>
                field.path !== 'PlatformSSO.AuthenticationMethod' ||
                option !== 'UserSecureEnclaveKey',
            )
            .map((option) => (
              <option key={option} value={option}>
                {option === 'true' ? 'Yes' : option === 'false' ? 'No' : option}
              </option>
            ))}
        </NativeSelect>
      ) : (
        <input
          disabled={disabled}
          type={field.valueType === 'integer' ? 'number' : 'text'}
          min={field.minimum}
          max={field.maximum}
          step={field.valueType === 'integer' ? 1 : undefined}
          value={
            typeof value === 'string' || typeof value === 'number' ? value : ''
          }
          placeholder={
            field.default ? `Apple default: ${field.default}` : undefined
          }
          onChange={(event) =>
            onChange(
              event.target.value === ''
                ? undefined
                : field.valueType === 'integer'
                  ? Number(event.target.value)
                  : event.target.value,
            )
          }
        />
      )}
    </Field>
  )
}
function LocalizedDescriptions({
  prefix,
  payload,
  disabled,
  onChange,
}: {
  readonly prefix: string
  readonly payload: BaselinePayload
  readonly disabled: boolean
  readonly onChange: (value: BaselinePayload) => void
}) {
  const [language, setLanguage] = useState('')
  return (
    <>
      {Object.entries(payload).map(([key, value]) => (
        <div key={key}>
          <Field id={`${prefix}-${key}`} label={`Description (${key})`}>
            <input
              disabled={disabled}
              value={typeof value === 'string' ? value : ''}
              onChange={(event) =>
                onChange(baselineUpdate(payload, key, event.target.value))
              }
            />
          </Field>
          <Button
            variant="secondary"
            onClick={() => onChange(baselineUpdate(payload, key, undefined))}
          >
            Remove language {key}
          </Button>
        </div>
      ))}
      <Field
        id={`${prefix}-new-language`}
        label="Language ID (for example en-US or default)"
      >
        <input
          disabled={disabled}
          value={language}
          onChange={(event) => setLanguage(event.target.value)}
        />
      </Field>
      <Button
        variant="secondary"
        disabled={
          disabled ||
          !language.trim() ||
          Object.hasOwn(payload, language.trim())
        }
        onClick={() => {
          onChange(baselineUpdate(payload, language.trim(), ''))
          setLanguage('')
        }}
      >
        Add language
      </Button>
    </>
  )
}
