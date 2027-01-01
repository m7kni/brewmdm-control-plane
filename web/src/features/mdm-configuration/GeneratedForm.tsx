import { Input, NativeSelect, Textarea } from '@m7kni/ui'
import { useId, useMemo, useState, type ReactNode } from 'react'
import { Button } from '../../components'
import { schemaHelpText } from './schema-help'
import type { BuilderField, BuilderType } from '../mdm-declarations/builder-api'
import { childFields } from '../mdm-declarations/BuilderFields'
import { schemaIndex } from '../mdm-declarations/schema-index'
import type { OrganisationValues } from '../organisation/organisation'
import {
  hasStoreSource,
  hasStoreVersion,
  managedAppSourceProblem,
  managedAppType,
  pinStopsUpdates,
  parseStoreVersionInput,
  storeVersionPath,
} from './managed-app-version'
import {
  isManagementProperties,
  ManagementPropertyJSON,
} from './management-property-json'
import {
  fieldFacts,
  fieldHint,
  sensitiveKeyName,
  supportFacts,
} from './schema-facts'

// Generated form grammar (frozen frame BuilderForm): one control per value
// kind, driven only by the catalogue's per-key facts. Client checks are hints;
// the server validates on save and is the only authority.

type Change = (value: unknown) => void

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function seed(field: BuilderField, fields: readonly BuilderField[]): unknown {
  if (field.valueType === 'dictionary')
    return Object.fromEntries(
      childFields(fields, field.path)
        .filter((f) => f.required && f.wireKey !== 'ANY' && !f.arrayItem)
        .map((f) => [f.wireKey, seed(f, fields)]),
    )
  if (field.valueType === 'array') return []
  if (field.valueType === 'boolean') return field.default === 'true'
  if (field.valueType === 'integer' || field.valueType === 'real')
    return Number(field.default ?? field.minimum ?? '0')
  return field.default ?? field.range?.[0] ?? ''
}

export const organisationInfoType = 'com.apple.management.organization-info'

const softwareUpdateSettingsType =
  'com.apple.configuration.softwareupdate.settings'

function softwareUpdateFields(fields: readonly BuilderField[]): BuilderField[] {
  // The ordinary declaration save cannot accept AppleSeed programme tokens.
  // Keep Apple's release values for token-free policy, including existing edits.
  return fields
    .filter(
      ({ path }) =>
        path !== 'Beta.OfferPrograms' &&
        !path.startsWith('Beta.OfferPrograms.') &&
        path !== 'Beta.RequireProgram' &&
        !path.startsWith('Beta.RequireProgram.'),
    )
    .map((field) =>
      field.path === 'Beta.ProgramEnrollment'
        ? {
            ...field,
            title: 'Beta programme enrolment',
            help: 'To disallow beta enrolment on supervised devices, select AlwaysOff. This removes the device from its current beta programme without changing its installed OS. Allowed lets users choose programmes from their Apple Account. This editor cannot offer or require a specific organisation programme.',
          }
        : field,
    )
}

export function initialPayload(
  type: BuilderType,
  organisation?: OrganisationValues,
): Record<string, unknown> {
  const payload = Object.fromEntries(
    childFields(type.fields, '')
      .filter((f) => f.required && !f.arrayItem)
      .map((f) => [f.wireKey, seed(f, type.fields)]),
  )
  if (
    type.family === 'declaration' &&
    type.payloadType === organisationInfoType &&
    organisation !== undefined
  ) {
    if (organisation.displayName !== '') payload.Name = organisation.displayName
    if (organisation.supportEmail !== '')
      payload.Email = organisation.supportEmail
    if (organisation.supportLink !== '') payload.URL = organisation.supportLink
  }
  return payload
}

export function fieldDomId(path: string): string {
  return `field-${path.replace(/[^A-Za-z0-9_-]/gu, '-')}`
}

// One key has one control per array element and per recursion level, so an id
// keeps the generated path for the first and numbers the later elements.
function itemDomPath(parent: string, item: BuilderField, index: number) {
  return `${parent}.${item.wireKey}${index === 0 ? '' : `-${index + 1}`}`
}

// The control a server parameter names. A declaration refusal gives the
// payload's own path with array positions; a profile refusal gives the
// generated path, which is already the id of the first control.
export function parameterDomId(
  fields: readonly BuilderField[],
  parameter: string,
): string {
  let path = ''
  let domPath = ''
  for (const segment of parameter.split('.')) {
    const children = childFields(fields, path)
    const item = children.find((f) => f.arrayItem)
    if (item !== undefined && /^\d+$/u.test(segment)) {
      domPath = itemDomPath(domPath, item, Number(segment))
      path = item.path
      continue
    }
    const field = children.find((f) => f.wireKey === segment && !f.arrayItem)
    if (field === undefined) return fieldDomId(parameter)
    domPath = domPath === '' ? segment : `${domPath}.${segment}`
    path = field.path
  }
  return fieldDomId(domPath)
}

function Facts({ facts }: { readonly facts: readonly string[] }) {
  return (
    <span className="flex min-w-0 flex-wrap gap-2 font-mono text-xs text-ink-muted">
      {facts.map((fact) => (
        <span key={fact} className="min-w-0 break-words">
          {fact}
        </span>
      ))}
    </span>
  )
}

async function fileToBase64(file: File): Promise<{
  readonly base64: string
  readonly summary: string
}> {
  const bytes = new Uint8Array(await file.arrayBuffer())
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  const hex = Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join(
    '',
  )
  return {
    base64: btoa(binary),
    summary: `${file.name}, ${bytes.length.toLocaleString('en-GB')} bytes, sha256 ${hex.slice(0, 16)}...`,
  }
}

function DataControl({
  id,
  value,
  onChange,
  describedBy,
}: {
  readonly id: string
  readonly value: unknown
  readonly onChange: Change
  readonly describedBy?: string
}) {
  const [summary, setSummary] = useState('')
  return (
    <div className="flex flex-col gap-1">
      <Input
        id={id}
        type="file"
        aria-describedby={describedBy}
        onChange={(event) => {
          const file = event.target.files?.[0]
          if (file === undefined) return
          void fileToBase64(file).then((result) => {
            setSummary(result.summary)
            onChange(result.base64)
          })
        }}
      />
      {summary !== '' || typeof value === 'string' ? (
        <span className="font-mono text-xs text-ink-muted">
          {summary ||
            (typeof value === 'string' && value !== ''
              ? `${value.length} base64 characters`
              : '')}
        </span>
      ) : null}
    </div>
  )
}

// Keep typed text only while it still represents the current model value.
export function numericDisplayText(
  draft: string | null,
  value: unknown,
): string {
  if (
    draft !== null &&
    ((typeof value === 'number' && Number(draft) === value) ||
      (typeof value === 'string' && draft === value) ||
      (draft.trim() === '' && value === undefined))
  )
    return draft
  return typeof value === 'string' || typeof value === 'number'
    ? String(value)
    : ''
}

function NumericTextControl({
  id,
  value,
  onChange,
  invalid,
  describedBy,
}: {
  readonly id: string
  readonly value: unknown
  readonly onChange: Change
  readonly invalid: boolean
  readonly describedBy?: string
}) {
  const [draft, setDraft] = useState<string | null>(null)
  return (
    <Input
      id={id}
      className="font-mono"
      inputMode="decimal"
      value={numericDisplayText(draft, value)}
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
      onChange={(event) => {
        const text = event.target.value
        setDraft(text)
        if (text.trim() === '') onChange(undefined)
        else {
          const number = Number(text)
          onChange(Number.isFinite(number) ? number : text)
        }
      }}
    />
  )
}

function ScalarControl({
  field,
  id,
  value,
  onChange,
  invalid,
  describedBy,
  label,
  concealed,
  exactProperty,
  storeVersion,
}: {
  readonly field: BuilderField
  readonly id: string
  readonly value: unknown
  readonly onChange: Change
  readonly invalid: boolean
  readonly describedBy?: string
  readonly label: string
  readonly concealed: boolean
  readonly exactProperty: boolean
  readonly storeVersion: boolean
}) {
  if (field.valueType === 'boolean' && !field.required) {
    const appleDefault =
      field.default === 'true' ? 'On' : field.default === 'false' ? 'Off' : null
    return (
      <NativeSelect
        id={id}
        value={typeof value === 'boolean' ? String(value) : ''}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy}
        onChange={(event) => {
          const next = event.target.value
          onChange(next === '' ? undefined : next === 'true')
        }}
      >
        <option value="">
          {appleDefault === null
            ? 'Not set'
            : `Not set (Apple default is ${appleDefault})`}
        </option>
        <option value="true">On</option>
        <option value="false">Off</option>
      </NativeSelect>
    )
  }
  if (field.valueType === 'boolean')
    return (
      <label className="flex items-center gap-2">
        <input
          id={id}
          type="checkbox"
          checked={value === true}
          aria-describedby={describedBy}
          onChange={(event) => onChange(event.target.checked)}
        />{' '}
        On
      </label>
    )
  if (field.range !== undefined && field.range.length > 0) {
    const current = value === undefined ? '' : String(value)
    return (
      <NativeSelect
        id={id}
        value={current}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy}
        onChange={(event) => {
          const next = event.target.value
          if (next === '') onChange(undefined)
          else
            onChange(
              field.valueType === 'integer' || field.valueType === 'real'
                ? Number(next)
                : next,
            )
        }}
      >
        {field.required ? null : <option value="">{''}</option>}
        {current !== '' && !field.range.includes(current) ? (
          <option value={current}>{current}</option>
        ) : null}
        {field.range.map((option) => (
          <option key={option} value={option}>
            {option}
          </option>
        ))}
      </NativeSelect>
    )
  }
  if (field.valueType === 'data')
    return (
      <DataControl
        id={id}
        value={value}
        onChange={onChange}
        describedBy={describedBy}
      />
    )
  if (field.valueType === 'any' || field.valueType === 'dictionary')
    return (
      <JSONControl
        id={id}
        label={label}
        value={value}
        onChange={onChange}
        objectOnly={field.valueType === 'dictionary'}
        concealed={concealed}
        removable={field.wireKey !== 'ANY'}
        exactProperty={exactProperty}
      />
    )
  if (field.valueType === 'real')
    return (
      <NumericTextControl
        id={id}
        value={value}
        onChange={onChange}
        invalid={invalid}
        describedBy={describedBy}
      />
    )
  const numeric = field.valueType === 'integer'
  // Secret-shaped key names are masked by name, never by value. A value inside
  // a masked dictionary is concealed whatever its own key is called.
  const secret = field.valueType === 'string' && concealed
  return (
    <Input
      id={id}
      type={secret ? 'password' : undefined}
      autoComplete={secret ? 'off' : undefined}
      className={numeric ? 'font-mono' : undefined}
      inputMode={numeric ? 'numeric' : undefined}
      value={
        typeof value === 'string' || typeof value === 'number' ? value : ''
      }
      aria-invalid={invalid || undefined}
      aria-describedby={describedBy}
      onChange={(event) => {
        const text = event.target.value
        if (storeVersion) onChange(parseStoreVersionInput(text))
        else if (!numeric)
          onChange(text === '' && !field.required ? undefined : text)
        else if (text.trim() === '') onChange(undefined)
        else {
          const number = Number(text)
          onChange(Number.isFinite(number) ? number : text)
        }
      }}
    />
  )
}

function JSONControl({
  id,
  label,
  value,
  onChange,
  objectOnly,
  concealed = false,
  removable = true,
  exactProperty = false,
}: {
  readonly id: string
  readonly label: string
  readonly value: unknown
  readonly onChange: Change
  readonly objectOnly: boolean
  readonly concealed?: boolean
  // A named key is omitted by clearing it. An entry of a free-form dictionary
  // is removed by its own button, so clearing it to type again keeps it.
  readonly removable?: boolean
  readonly exactProperty?: boolean
}) {
  const exact =
    exactProperty && value instanceof ManagementPropertyJSON ? value : null
  const [text, setText] = useState(() =>
    exact !== null || value === undefined ? '' : JSON.stringify(value),
  )
  const [invalid, setInvalid] = useState(false)
  const shown = exact?.source ?? text
  const refused = exact === null ? invalid : exact.parsed === undefined
  const change = (entered: string) => {
    if (exactProperty) {
      onChange(new ManagementPropertyJSON(entered))
      return
    }
    setText(entered)
    if (entered.trim() === '' && removable) {
      setInvalid(false)
      onChange(undefined)
      return
    }
    try {
      const next: unknown = JSON.parse(entered)
      if (
        objectOnly &&
        (next === null || typeof next !== 'object' || Array.isArray(next))
      )
        throw new Error('dictionary')
      setInvalid(false)
      onChange(next)
    } catch {
      setInvalid(true)
    }
  }
  const problem = refused ? (
    <span role="alert" className="text-sm text-warn">
      ◆ Not a JSON {objectOnly ? 'dictionary' : 'value'}. Put text in double
      quotes.{' '}
      {exactProperty
        ? 'Correct this value before saving.'
        : 'The last valid value is kept.'}
    </span>
  ) : null
  // A textarea cannot hide its text, so a masked value is a password input.
  if (concealed)
    return (
      <>
        <Input
          id={id}
          type="password"
          autoComplete="off"
          className="font-mono"
          aria-label={label}
          aria-invalid={refused || undefined}
          value={shown}
          onChange={(event) => change(event.target.value)}
        />
        {problem}
      </>
    )
  return (
    <>
      <Textarea
        id={id}
        className="font-mono"
        aria-label={label}
        aria-invalid={refused || undefined}
        value={shown}
        onChange={(event) => change(event.target.value)}
      />
      {problem}
    </>
  )
}

function FieldRow({
  label,
  labelFor,
  labelId,
  required,
  facts,
  stacked = false,
  children,
}: {
  readonly label: string
  readonly labelFor?: string
  readonly labelId?: string
  readonly required: boolean
  readonly facts: readonly string[]
  readonly stacked?: boolean
  readonly children: ReactNode
}) {
  return (
    <div
      className={
        stacked
          ? 'grid grid-cols-1 gap-2 border-b border-border py-3'
          : 'grid gap-2 border-b border-border py-3 md:grid-cols-2'
      }
    >
      <div className="flex min-w-0 flex-col gap-1">
        {labelFor !== undefined ? (
          <label className="font-medium" htmlFor={labelFor}>
            {label}
            {required ? (
              <span className="ml-2 font-mono text-xs"> REQUIRED</span>
            ) : null}
          </label>
        ) : (
          <span className="font-medium" id={labelId}>
            {label}
            {required ? (
              <span className="ml-2 font-mono text-xs"> REQUIRED</span>
            ) : null}
          </span>
        )}
        <Facts facts={facts} />
      </div>
      <div className="flex min-w-0 flex-col gap-2">{children}</div>
    </div>
  )
}

export function ValueField({
  field,
  fields,
  value,
  onChange,
  serverErrors = {},
  operatorNote,
  keyPath = field.path,
  domPath = field.path,
  title,
  insideMasked = false,
  insideArray = false,
  exactProperty = false,
  managedAppVersion = false,
}: {
  readonly field: BuilderField
  readonly fields: readonly BuilderField[]
  readonly value: unknown
  readonly onChange: Change
  readonly serverErrors?: Readonly<Record<string, string>>
  readonly operatorNote?: string
  // The payload's own path to this value, and the path its id is made from.
  readonly keyPath?: string
  readonly domPath?: string
  readonly title?: string
  readonly insideMasked?: boolean
  // Inside an array the label sits above its control: two columns at every
  // level would leave a nested entry no width.
  readonly insideArray?: boolean
  readonly exactProperty?: boolean
  readonly managedAppVersion?: boolean
}) {
  const serverError =
    serverErrors[keyPath] ??
    (domPath === field.path ? serverErrors[field.path] : undefined) ??
    null
  const concealed = insideMasked || sensitiveKeyName(field.wireKey)
  const generated = useId()
  const id = fieldDomId(domPath)
  const label = title ?? (field.title || field.wireKey)
  const facts = fieldFacts(field, fields)
  const hint = fieldHint(field, value)
  const hintId = `${generated}-hint`
  const errorId = `${generated}-error`
  const describedBy =
    [hint !== null ? hintId : null, serverError ? errorId : null]
      .filter(Boolean)
      .join(' ') || undefined
  const children = childFields(fields, field.path)
  const messages = (
    <>
      {hint !== null ? (
        <span id={hintId} className="text-sm text-warn">
          ◆ {hint}
        </span>
      ) : null}
      {serverError ? (
        <span id={errorId} className="text-sm text-fail">
          ● {serverError}
        </span>
      ) : null}
    </>
  )

  if (field.valueType === 'dictionary' && children.length > 0) {
    const object = record(value)
    const wildcard = children.find((f) => f.wireKey === 'ANY')
    const named = children.filter((f) => f.wireKey !== 'ANY' && !f.arrayItem)
    const set = (name: string, next: unknown) => {
      // In place: an entry that moved while typed in would lose its focus.
      const entries = Object.entries(object)
        .filter(([k]) => k !== name || next !== undefined)
        .map(([k, v]): [string, unknown] => [k, k === name ? next : v])
      if (next !== undefined && !Object.hasOwn(object, name))
        entries.push([name, next])
      onChange(
        entries.length === 0 && !field.required
          ? undefined
          : Object.fromEntries(entries),
      )
    }
    return (
      <FieldRow
        label={label}
        labelId={`${id}-label`}
        required={field.required}
        facts={facts}
        stacked={insideArray}
      >
        <div
          role="group"
          aria-labelledby={`${id}-label`}
          className="flex flex-col gap-1 border-l border-border pl-3"
        >
          {named.map((child) => (
            <ValueField
              key={child.path}
              field={child}
              fields={fields}
              value={object[child.wireKey]}
              onChange={(next) => set(child.wireKey, next)}
              serverErrors={serverErrors}
              managedAppVersion={
                managedAppVersion && child.path === storeVersionPath
              }
              operatorNote={
                managedAppVersion && child.path === storeVersionPath
                  ? 'Enter the App Store external version identifier, not a marketing version. Leave blank for no pin. A pin disables automatic updates and never downgrades a newer app.'
                  : undefined
              }
              keyPath={`${keyPath}.${child.wireKey}`}
              domPath={`${domPath}.${child.wireKey}`}
              insideMasked={concealed}
              insideArray={insideArray}
            />
          ))}
          {wildcard !== undefined ? (
            <WildcardEntries
              field={field}
              wildcard={wildcard}
              fields={fields}
              object={object}
              named={named.map((f) => f.wireKey)}
              set={set}
              concealed={concealed}
              serverErrors={serverErrors}
              keyPath={keyPath}
              domPath={domPath}
              insideArray={insideArray}
              exactProperty={exactProperty}
            />
          ) : null}
        </div>
        {operatorNote !== undefined ? (
          <span className="text-sm text-warn">{operatorNote}</span>
        ) : null}
        {messages}
      </FieldRow>
    )
  }

  if (field.valueType === 'array') {
    const values = Array.isArray(value) ? value : []
    const item = children.find((f) => f.arrayItem)
    return (
      <FieldRow
        label={label}
        labelId={`${id}-label`}
        required={field.required}
        facts={facts}
        stacked={insideArray || item?.valueType === 'dictionary'}
      >
        <div
          role="group"
          aria-labelledby={`${id}-label`}
          className="flex flex-col gap-2"
        >
          {values.map((entry, index) => (
            <div
              key={index}
              className="flex flex-wrap items-start gap-2 border-l border-border pl-3"
            >
              <span className="font-mono text-xs text-ink-muted">
                {index + 1}
              </span>
              <div
                className={
                  item?.valueType === 'dictionary'
                    ? 'order-last min-w-0 basis-full'
                    : 'min-w-0 flex-1'
                }
              >
                {item === undefined ? (
                  <JSONControl
                    id={`${id}-${index}`}
                    label={`${label} ${index + 1}`}
                    value={entry}
                    onChange={(next) =>
                      onChange(
                        values.map((old, j) => (j === index ? next : old)),
                      )
                    }
                    objectOnly={false}
                    concealed={concealed}
                  />
                ) : (
                  <ValueField
                    field={{ ...item, required: true }}
                    fields={fields}
                    title={`${label} ${index + 1}`}
                    value={entry}
                    onChange={(next) =>
                      onChange(
                        values.map((old, j) => (j === index ? next : old)),
                      )
                    }
                    serverErrors={serverErrors}
                    keyPath={`${keyPath}.${index}`}
                    domPath={itemDomPath(domPath, item, index)}
                    insideMasked={concealed}
                    insideArray
                  />
                )}
              </div>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  const next = values.filter((_, j) => j !== index)
                  onChange(
                    next.length === 0 && !field.required ? undefined : next,
                  )
                }}
              >
                Remove
              </Button>
            </div>
          ))}
          <div>
            <Button
              size="sm"
              variant="secondary"
              onClick={() =>
                onChange([
                  ...values,
                  item === undefined ? '' : seed(item, fields),
                ])
              }
            >
              Add item
            </Button>
          </div>
        </div>
        {messages}
      </FieldRow>
    )
  }

  const checkbox = field.valueType === 'boolean' && field.required
  return (
    <FieldRow
      label={managedAppVersion ? 'App Store version pin' : label}
      labelFor={checkbox ? undefined : id}
      labelId={checkbox ? `${id}-label` : undefined}
      required={field.required}
      facts={facts}
      stacked={insideArray}
    >
      <ScalarControl
        field={field}
        id={id}
        value={value}
        onChange={onChange}
        invalid={hint !== null || Boolean(serverError)}
        describedBy={describedBy}
        label={label}
        concealed={concealed}
        exactProperty={exactProperty}
        storeVersion={managedAppVersion}
      />
      {field.help !== '' ? (
        <span className="whitespace-pre-line text-sm text-ink-muted">
          {schemaHelpText(field.help)}
        </span>
      ) : null}
      {operatorNote !== undefined ? (
        <span className="text-sm text-warn">{operatorNote}</span>
      ) : null}
      {messages}
    </FieldRow>
  )
}

function WildcardEntries({
  field,
  wildcard,
  fields,
  object,
  named,
  set,
  concealed,
  serverErrors,
  keyPath,
  domPath,
  insideArray,
  exactProperty,
}: {
  readonly field: BuilderField
  readonly wildcard: BuilderField
  readonly fields: readonly BuilderField[]
  readonly object: Record<string, unknown>
  readonly named: readonly string[]
  readonly set: (name: string, value: unknown) => void
  readonly concealed: boolean
  readonly serverErrors: Readonly<Record<string, string>>
  readonly keyPath: string
  readonly domPath: string
  readonly insideArray: boolean
  readonly exactProperty: boolean
}) {
  const [key, setKey] = useState('')
  const keyId = useId()
  const label = field.title || field.wireKey
  return (
    <>
      {Object.entries(object)
        .filter(([name]) => !named.includes(name))
        .map(([name, entry], index) => (
          <div key={name} className="flex flex-wrap items-start gap-2">
            <div className="min-w-0 flex-1">
              <ValueField
                field={{ ...wildcard, required: true }}
                fields={fields}
                title={name}
                value={entry}
                onChange={(next) => set(name, next)}
                serverErrors={serverErrors}
                keyPath={`${keyPath}.${name}`}
                domPath={itemDomPath(domPath, wildcard, index)}
                insideMasked={concealed}
                insideArray={insideArray}
                exactProperty={exactProperty}
              />
            </div>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => set(name, undefined)}
            >
              Remove
            </Button>
          </div>
        ))}
      <div className="flex flex-wrap items-center gap-2">
        <label className="sr-only" htmlFor={keyId}>
          {label} key
        </label>
        <Input
          id={keyId}
          className="font-mono"
          value={key}
          onChange={(event) => setKey(event.target.value)}
        />
        <Button
          size="sm"
          variant="secondary"
          disabled={key.trim() === '' || Object.hasOwn(object, key.trim())}
          onClick={() => {
            set(
              key.trim(),
              exactProperty
                ? new ManagementPropertyJSON('""')
                : seed(wildcard, fields),
            )
            setKey('')
          }}
        >
          Add key
        </Button>
      </div>
    </>
  )
}

export function GeneratedForm({
  type,
  payload,
  onChange,
  serverErrors,
}: {
  readonly type: BuilderType
  readonly payload: Record<string, unknown>
  readonly onChange: (payload: Record<string, unknown>) => void
  readonly serverErrors: Readonly<Record<string, string>>
}) {
  // A root "ANY" is a wildcard over the payload's own keys, not a key named
  // ANY; it is not offered as a field. A declaration whose only key is that
  // wildcard (management properties) is one free-form dictionary.
  const any = schemaIndex(type.fields).byPath.get('ANY')
  const properties =
    type.family === 'declaration' && any?.wireKey === 'ANY' ? any : undefined
  const managedApp =
    type.family === 'declaration' && type.payloadType === managedAppType
  // Do not silently scrub a retained pin when its source is changed or invalid.
  // Leave that pin visible for correction, but don't offer a new one there.
  const hidePin =
    managedApp && !hasStoreSource(payload) && !hasStoreVersion(payload)
  const softwareUpdate =
    type.family === 'declaration' &&
    type.payloadType === softwareUpdateSettingsType
  // The same list across key presses, so it is indexed once.
  const fields = useMemo(() => {
    let offered = type.fields
    if (hidePin) {
      offered = offered.filter((field) => field.path !== storeVersionPath)
    }
    return softwareUpdate ? softwareUpdateFields(offered) : offered
  }, [type.fields, hidePin, softwareUpdate])
  const sourceProblem = managedApp ? managedAppSourceProblem(payload) : null
  const top = childFields(fields, '').filter(
    (f) => !f.arrayItem && f.wireKey !== 'ANY',
  )
  const required = top.filter((f) => f.required)
  const optional = top.filter((f) => !f.required)
  const set = (name: string, value: unknown) => {
    const entries = Object.entries(payload).filter(([k]) => k !== name)
    if (value !== undefined) entries.push([name, value])
    onChange(Object.fromEntries(entries))
  }
  const render = (field: BuilderField) => (
    <ValueField
      key={field.path}
      field={field}
      fields={fields}
      value={payload[field.wireKey]}
      onChange={(value) => set(field.wireKey, value)}
      managedAppVersion={managedApp && field.path === 'InstallBehavior'}
      serverErrors={
        sourceProblem === null
          ? serverErrors
          : { ...serverErrors, [sourceProblem.path]: sourceProblem.message }
      }
      operatorNote={
        type.family === 'profile' &&
        type.payloadType === 'com.apple.applicationaccess' &&
        (field.path === 'allowRemoteScreenObservation' ||
          field.path === 'allowScreenShot')
          ? 'Turning off either remote screen observation or screenshots and screen recording also turns off Screen Sharing on macOS, ends active sessions and prevents users from turning Screen Sharing back on in System Settings.'
          : managedApp &&
              field.path === 'UpdateBehavior' &&
              pinStopsUpdates(payload)
            ? 'The pinned version is in effect, so automatic updates are not. Clear the pin to use them.'
            : undefined
      }
    />
  )
  return (
    <>
      <section
        aria-label="Payload support"
        className="border-b border-border py-3"
      >
        <Facts facts={supportFacts(type)} />
        {type.payloadType === 'com.apple.configuration.battery.settings' && (
          <p>
            Battery ship mode requires a supervised iPhone or iPad on 27.3 or
            later and is unavailable on Shared iPad. The device reports
            preparing while it discharges. Once it reports shippable, it locks
            ship mode for a time and may report reverting before normal charging
            resumes.
          </p>
        )}
      </section>
      {required.length > 0 ? (
        <section aria-labelledby="generated-required" className="flex flex-col">
          <h2
            id="generated-required"
            className="m-0 pt-3 text-sm font-semibold"
          >
            Required
          </h2>
          {required.map(render)}
        </section>
      ) : null}
      {optional.length > 0 ? (
        <section aria-label={type.title} className="flex flex-col">
          {optional.map(render)}
        </section>
      ) : null}
      {properties !== undefined ? (
        <section aria-label={type.title} className="flex flex-col">
          <ValueField
            field={{
              ...properties,
              path: '',
              valueType: 'dictionary',
              required: false,
            }}
            fields={type.fields}
            value={payload}
            onChange={(next) => onChange(record(next))}
            exactProperty={isManagementProperties(type)}
          />
          <p className="m-0 text-sm text-ink-muted">
            Name each property and give it a JSON value: text in double quotes,
            a number, true, false, null, a list or a dictionary. An activation
            predicate reads one as @property(name).
          </p>
        </section>
      ) : null}
    </>
  )
}
