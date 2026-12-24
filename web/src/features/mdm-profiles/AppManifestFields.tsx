import { NativeSelect } from '@m7kni/ui'
import { useId } from 'react'
import { Button, Field } from '../../components'
import { entryTypes, namedFields, type SettingField } from './app-manifest'
import { newSetting, type SettingEntry } from './app-manifest-values'

interface DraftProps {
  readonly entries: readonly SettingEntry[]
  readonly onChange: (entries: readonly SettingEntry[]) => void
}

function booleanChoiceValue(field: SettingField, yes: boolean): string {
  // Keep the preference value intact; only the Yes/No labels are inverted.
  return yes !== (field.inverted === true) ? 'true' : 'false'
}

function defaultLabel(field: SettingField): string | undefined {
  const value = field.defaultText
  if (
    value === undefined ||
    !field.inverted ||
    (field.choices && !field.allowOther)
  )
    return value
  return value === booleanChoiceValue(field, true) ? 'Yes' : 'No'
}

function guidance(field: SettingField): string | undefined {
  const defaultText = defaultLabel(field)
  return (
    [
      field.help,
      defaultText === undefined
        ? undefined
        : `Default: ${defaultText || '(empty string)'}.`,
      field.min === undefined ? undefined : `Minimum: ${field.min}.`,
      field.max === undefined ? undefined : `Maximum: ${field.max}.`,
      field.kind === 'date'
        ? 'Use UTC with whole seconds, for example 2030-01-02T03:04:05Z.'
        : undefined,
      field.kind === 'data' ? 'Enter padded standard base64.' : undefined,
    ]
      .filter(Boolean)
      .join(' ') || undefined
  )
}

function AddField({
  label,
  fields,
  onAdd,
}: {
  readonly label: string
  readonly fields: readonly SettingField[]
  readonly onAdd: (field: SettingField) => void
}) {
  const id = useId()
  if (fields.length === 0) return null
  return (
    <Field id={id} label={label}>
      <NativeSelect
        value=""
        onChange={(event) => {
          const value = event.target.value
          if (value !== '') {
            const field = fields[Number(value)]
            if (field) onAdd(field)
          }
        }}
      >
        <option value="">Choose</option>
        {fields.map((field, index) => (
          <option key={`${index}/${field.name}`} value={index}>
            {field.title}
          </option>
        ))}
      </NativeSelect>
    </Field>
  )
}

function FixedFields({
  fields,
  entries,
  onChange,
}: DraftProps & { readonly fields: readonly SettingField[] }) {
  const available = namedFields(fields).filter(
    ({ name }) => !entries.some((entry) => entry.name === name),
  )
  const id = useId()
  return (
    <>
      <EntryList entries={entries} onChange={onChange} />
      {available.length > 0 ? (
        <Field id={id} label="Add setting">
          <NativeSelect
            value=""
            onChange={(event) => {
              const field = available.find(
                ({ name }) => name === event.target.value,
              )
              if (field) onChange([...entries, newSetting(field)])
            }}
          >
            <option value="">Choose a setting</option>
            {available.map(({ name, title }) => (
              <option key={name} value={name}>
                {title === name ? title : `${title} (${name})`}
              </option>
            ))}
          </NativeSelect>
        </Field>
      ) : null}
    </>
  )
}

function EntryList({
  entries,
  onChange,
  keyLabel,
}: DraftProps & { readonly keyLabel?: string }) {
  return entries.map((entry) => {
    const update = (next: SettingEntry) =>
      onChange(entries.map((item) => (item.id === next.id ? next : item)))
    return (
      <div key={entry.id}>
        {keyLabel ? (
          <Field id={`${entry.id}-key`} label={keyLabel}>
            <input
              value={entry.name}
              onChange={(event) =>
                update({ ...entry, name: event.target.value })
              }
            />
          </Field>
        ) : null}
        <Setting entry={entry} onChange={update} />
        <Button
          size="sm"
          variant="secondary"
          onClick={() => onChange(entries.filter(({ id }) => id !== entry.id))}
        >
          Remove {entry.field.title}
        </Button>
      </div>
    )
  })
}

function Collection({
  entry,
  entries,
  onChange,
}: DraftProps & { readonly entry: SettingEntry }) {
  const { field } = entry
  const children = field.children
  const template =
    field.kind === 'dictionary'
      ? children.find(({ name }) => name === '{{value}}')
      : undefined
  const keyLabel =
    field.kind === 'dictionary'
      ? (children.find(({ name }) => name === '{{key}}')?.title ?? 'Key')
      : undefined
  const hint = guidance(field)
  return (
    <fieldset>
      <legend>{field.title}</legend>
      {hint ? <p>{hint}</p> : null}
      {entries.length === 0 ? (
        <p>An empty {field.kind} is sent unless this setting is removed.</p>
      ) : null}
      {field.kind === 'dictionary' && children.length > 0 && !template ? (
        <FixedFields fields={children} entries={entries} onChange={onChange} />
      ) : (
        <>
          <EntryList
            entries={entries}
            onChange={onChange}
            {...(keyLabel ? { keyLabel } : {})}
          />
          {template || (field.kind === 'array' && children.length === 1) ? (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                const next = template ?? children[0]
                if (next) onChange([...entries, newSetting(next, '')])
              }}
            >
              {template ? 'Add entry' : 'Add item'}
            </Button>
          ) : (
            <AddField
              label={keyLabel ? 'Add entry type' : 'Add item type'}
              fields={children.length ? children : entryTypes}
              onAdd={(next) => onChange([...entries, newSetting(next, '')])}
            />
          )}
        </>
      )}
    </fieldset>
  )
}

function Setting({
  entry,
  onChange,
}: {
  readonly entry: SettingEntry
  readonly onChange: (entry: SettingEntry) => void
}) {
  const { field, id, value } = entry
  if (value !== null && typeof value !== 'string')
    return (
      <Collection
        entry={entry}
        entries={value}
        onChange={(entries) => onChange({ ...entry, value: entries })}
      />
    )
  const setValue = (text: string | null) => onChange({ ...entry, value: text })
  const choices = field.choices
  const hint = guidance(field)
  return (
    <>
      <Field id={id} label={field.title} hint={hint}>
        {choices && !field.allowOther ? (
          <NativeSelect
            value={String(
              choices.findIndex((choice) => choice.value === value),
            )}
            onChange={(event) =>
              setValue(choices[Number(event.target.value)]?.value ?? null)
            }
          >
            <option value="-1">Choose a value</option>
            {choices.map(({ value: choice, title }, index) => (
              <option key={`${index}/${choice}`} value={index}>
                {title}
              </option>
            ))}
          </NativeSelect>
        ) : field.kind === 'boolean' ? (
          <NativeSelect
            value={value ?? ''}
            onChange={(event) => setValue(event.target.value || null)}
          >
            <option value="">Choose a value</option>
            <option value={booleanChoiceValue(field, true)}>Yes</option>
            <option value={booleanChoiceValue(field, false)}>No</option>
          </NativeSelect>
        ) : (
          <input
            type={field.sensitive ? 'password' : 'text'}
            value={value ?? ''}
            spellCheck={false}
            list={choices ? `${id}-choices` : undefined}
            onChange={(event) => setValue(event.target.value)}
          />
        )}
      </Field>
      {choices && field.allowOther ? (
        <datalist id={`${id}-choices`}>
          {choices.map(({ value: choice, title }, index) => (
            <option key={`${index}/${choice}`} value={choice} label={title} />
          ))}
        </datalist>
      ) : null}
      {field.defaultText !== undefined ? (
        <Button
          size="sm"
          variant="secondary"
          onClick={() => setValue(field.defaultText ?? null)}
        >
          Use default
        </Button>
      ) : value === null &&
        (field.kind === 'string' || field.kind === 'data') ? (
        <Button size="sm" variant="secondary" onClick={() => setValue('')}>
          Set empty value
        </Button>
      ) : null}
    </>
  )
}

export function AppManifestFields({
  fields,
  entries,
  disabled,
  onChange,
}: DraftProps & {
  readonly fields: readonly SettingField[]
  readonly disabled: boolean
}) {
  return (
    <fieldset disabled={disabled}>
      <legend>App settings</legend>
      <p>
        Add only the settings you want to manage. Omitted settings and their
        defaults are not sent. Check the app and version support before
        assigning.
      </p>
      <FixedFields fields={fields} entries={entries} onChange={onChange} />
    </fieldset>
  )
}
