import { NativeSelect } from '@m7kni/ui'
import { useId, useState } from 'react'
import { Button, Field } from '../../components'
import type { BuilderField, BuilderSupport, BuilderType } from './builder-api'
import { schemaIndex } from './schema-index'

export function SupportFacts({
  rows,
}: {
  readonly rows: readonly BuilderSupport[]
}) {
  return (
    <ul>
      {rows
        .filter((r) => r.Introduced !== 'n/a')
        .map((r) => (
          <li key={r.OS}>
            {r.OS} {r.Introduced ?? 'floor unspecified'}; enrollments:{' '}
            {r.AllowedEnrollments?.join(', ') ?? 'see server qualification'};
            scopes: {r.AllowedScopes?.join(', ') ?? 'see server qualification'}
            {r.DeviceChannel !== undefined
              ? `; device channel: ${r.DeviceChannel ? 'yes' : 'no'}`
              : ''}
            {r.UserChannel !== undefined
              ? `; user channel: ${r.UserChannel ? 'yes' : 'no'}`
              : ''}
            {r.Supervised ||
            (r.AllowedEnrollments?.includes('supervised') &&
              !r.AllowedEnrollments.some((e) => e === 'device' || e === 'user'))
              ? '; supervised only'
              : ''}
            {r.RequiresADE ? '; ADE required' : ''}
            {r.Deprecated ? `; deprecated ${r.Deprecated}` : ''}
            {r.Removed ? `; removed ${r.Removed}` : ''}
            {r.UserEnrollmentMode
              ? `; User Enrollment mode: ${r.UserEnrollmentMode}`
              : ''}
            {r.SharedIPadMode ? `; Shared iPad mode: ${r.SharedIPadMode}` : ''}
            {r.SharedIPadDeviceChannel !== undefined
              ? `; Shared iPad device channel: ${r.SharedIPadDeviceChannel ? 'yes' : 'no'}`
              : ''}
            {r.SharedIPadUserChannel !== undefined
              ? `; Shared iPad user channel: ${r.SharedIPadUserChannel ? 'yes' : 'no'}`
              : ''}
            {r.SharedIPadAllowedScopes !== undefined
              ? `; Shared iPad scopes: ${r.SharedIPadAllowedScopes.join(', ') || 'none'}`
              : ''}
          </li>
        ))}
    </ul>
  )
}
export function childFields(
  fields: readonly BuilderField[],
  path: string,
): readonly BuilderField[] {
  // A recursive value is described by the ancestor it repeats. Rendering stays
  // finite: each level shows only the entries its value holds.
  const { byPath, children } = schemaIndex(fields)
  return children.get(byPath.get(path)?.recursesTo ?? path) ?? []
}
function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}
function seed(field: BuilderField, fields: readonly BuilderField[]): unknown {
  if (field.valueType === 'dictionary')
    return Object.fromEntries(
      childFields(fields, field.path)
        .filter((f) => f.required && f.wireKey !== 'ANY')
        .map((f) => [f.wireKey, seed(f, fields)]),
    )
  if (field.valueType === 'array') return []
  if (field.valueType === 'boolean') return field.default === 'true'
  if (field.valueType === 'integer' || field.valueType === 'real')
    return Number(field.default ?? field.minimum ?? '0')
  return field.default ?? field.range?.[0] ?? ''
}
export function initialBuilderPayload(
  type: BuilderType,
): Record<string, unknown> {
  return Object.fromEntries(
    childFields(type.fields, '')
      .filter((f) => f.required)
      .map((f) => [f.wireKey, seed(f, type.fields)]),
  )
}

function Dictionary({
  field,
  fields,
  value,
  onChange,
}: {
  readonly field: BuilderField
  readonly fields: readonly BuilderField[]
  readonly value: unknown
  readonly onChange: (v: unknown) => void
}) {
  const object = record(value)
  const children = childFields(fields, field.path)
  const wildcard = children.find((f) => f.wireKey === 'ANY')
  const [key, setKey] = useState('')
  const id = useId()
  if (children.length === 0)
    return <AnyValue value={object} onChange={onChange} objectOnly />
  const set = (name: string, v: unknown) => {
    const entries = Object.entries(object).filter(([k]) => k !== name)
    if (v !== undefined) entries.push([name, v])
    onChange(Object.fromEntries(entries))
  }
  return (
    <>
      {children
        .filter((f) => f.wireKey !== 'ANY')
        .map((f) => (
          <ValueField
            key={f.path}
            field={f}
            fields={fields}
            value={object[f.wireKey]}
            onChange={(v) => set(f.wireKey, v)}
          />
        ))}
      {wildcard ? (
        <>
          {Object.entries(object).map(([name, v]) => (
            <fieldset key={name}>
              <legend>{name}</legend>
              <ValueField
                field={{ ...wildcard, title: name, required: true }}
                fields={fields}
                value={v}
                onChange={(next) => set(name, next)}
              />
              <Button variant="secondary" onClick={() => set(name, undefined)}>
                Remove dictionary entry {name}
              </Button>
            </fieldset>
          ))}
          <Field id={id} label={`${field.title} dictionary key`}>
            <input value={key} onChange={(e) => setKey(e.target.value)} />
          </Field>
          <Button
            variant="secondary"
            disabled={!key.trim() || Object.hasOwn(object, key.trim())}
            onClick={() => {
              set(key.trim(), seed(wildcard, fields))
              setKey('')
            }}
          >
            Add dictionary entry to {field.title}
          </Button>
        </>
      ) : null}
    </>
  )
}
function ValueField({
  field,
  fields,
  value,
  onChange,
}: {
  readonly field: BuilderField
  readonly fields: readonly BuilderField[]
  readonly value: unknown
  readonly onChange: (v: unknown) => void
}) {
  const id = useId()
  const present = value !== undefined
  const label = field.title || field.wireKey
  const children = childFields(fields, field.path)
  let control
  if (field.valueType === 'dictionary')
    control = (
      <Dictionary
        field={field}
        fields={fields}
        value={value}
        onChange={onChange}
      />
    )
  else if (field.valueType === 'array') {
    const values = Array.isArray(value) ? value : []
    const item = children.find((f) => f.arrayItem)
    control = (
      <>
        {values.map((v, i) => (
          <fieldset key={i}>
            <legend>
              {label} item {i + 1}
            </legend>
            {item ? (
              <ValueField
                field={{
                  ...item,
                  title: `${label} item ${i + 1}`,
                  required: true,
                }}
                fields={fields}
                value={v}
                onChange={(next) =>
                  onChange(values.map((old, j) => (i === j ? next : old)))
                }
              />
            ) : (
              <p role="alert">
                Array item metadata unavailable. Values are retained unchanged.
              </p>
            )}
            <Button
              variant="secondary"
              onClick={() => onChange(values.filter((_, j) => i !== j))}
            >
              Remove {label} item {i + 1}
            </Button>
          </fieldset>
        ))}
        <Button
          variant="secondary"
          disabled={!item}
          onClick={() => item && onChange([...values, seed(item, fields)])}
        >
          Add {label} item
        </Button>
      </>
    )
  } else if (field.valueType === 'boolean')
    control = (
      <NativeSelect
        value={value === true ? 'true' : 'false'}
        onChange={(e) => onChange(e.target.value === 'true')}
      >
        <option value="false">False</option>
        <option value="true">True</option>
      </NativeSelect>
    )
  else if (field.range?.length)
    control = (
      <NativeSelect
        value={String(value ?? '')}
        onChange={(e) =>
          onChange(
            field.valueType === 'integer' || field.valueType === 'real'
              ? Number(e.target.value)
              : e.target.value,
          )
        }
      >
        {!field.range.includes(String(value ?? '')) ? (
          <option value={String(value ?? '')}>{String(value ?? '')}</option>
        ) : null}
        {field.range.map((v) => (
          <option key={v} value={v}>
            {v}
          </option>
        ))}
      </NativeSelect>
    )
  else if (field.valueType === 'any')
    control = <AnyValue value={value} onChange={onChange} />
  else
    control = (
      <input
        type={
          field.valueType === 'integer' || field.valueType === 'real'
            ? 'number'
            : 'text'
        }
        min={field.minimum}
        max={field.maximum}
        step={
          field.valueType === 'real'
            ? 'any'
            : field.valueType === 'integer'
              ? 1
              : undefined
        }
        value={
          typeof value === 'string' || typeof value === 'number' ? value : ''
        }
        onChange={(e) =>
          onChange(
            field.valueType === 'integer' || field.valueType === 'real'
              ? e.target.value === ''
                ? undefined
                : Number(e.target.value)
              : e.target.value,
          )
        }
      />
    )
  return (
    <fieldset>
      <legend>
        {label}
        {field.required ? ' (required)' : ''}
      </legend>
      <p>{field.help}</p>
      <details>
        <summary>Support for {label}</summary>
        <SupportFacts rows={field.support} />
      </details>
      {!present && !field.required ? (
        <Button
          variant="secondary"
          onClick={() => onChange(seed(field, fields))}
        >
          Configure {label}
        </Button>
      ) : (
        <>
          {field.valueType === 'dictionary' || field.valueType === 'array' ? (
            control
          ) : (
            <Field
              id={id}
              label={label}
              hint={
                field.valueType === 'data'
                  ? 'Base64-encoded data.'
                  : field.valueType === 'date'
                    ? 'RFC 3339 date.'
                    : undefined
              }
            >
              {control}
            </Field>
          )}
          {!field.required ? (
            <Button variant="secondary" onClick={() => onChange(undefined)}>
              Omit {label}
            </Button>
          ) : null}
        </>
      )}
    </fieldset>
  )
}
function AnyValue({
  value,
  onChange,
  objectOnly = false,
}: {
  readonly value: unknown
  readonly onChange: (v: unknown) => void
  readonly objectOnly?: boolean
}) {
  const [text, setText] = useState(JSON.stringify(value ?? null))
  const [error, setError] = useState('')
  const [seen, setSeen] = useState(value)
  if (seen !== value) {
    setSeen(value)
    setText(JSON.stringify(value ?? null))
    setError('')
  }
  return (
    <>
      <textarea
        aria-label="JSON value"
        value={text}
        onChange={(e) => {
          setText(e.target.value)
          try {
            const next: unknown = JSON.parse(e.target.value)
            if (
              objectOnly &&
              (next === null || typeof next !== 'object' || Array.isArray(next))
            )
              throw new Error('Dictionary required')
            setSeen(next)
            onChange(next)
            setError('')
            e.target.setCustomValidity('')
          } catch {
            setError('Enter a valid JSON value before applying.')
            e.target.setCustomValidity('Enter a valid JSON value.')
          }
        }}
      />
      {error ? <p role="alert">{error}</p> : null}
    </>
  )
}
export function BuilderFields({
  type,
  payload,
  onChange,
}: {
  readonly type: BuilderType
  readonly payload: Record<string, unknown>
  readonly onChange: (v: Record<string, unknown>) => void
}) {
  return (
    <>
      {childFields(type.fields, '').map((field) => (
        <ValueField
          key={field.path}
          field={field}
          fields={type.fields}
          value={payload[field.wireKey]}
          onChange={(value) => {
            const entries = Object.entries(payload).filter(
              ([k]) => k !== field.wireKey,
            )
            if (value !== undefined) entries.push([field.wireKey, value])
            onChange(Object.fromEntries(entries))
          }}
        />
      ))}
    </>
  )
}
