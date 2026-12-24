import { NativeSelect } from '@m7kni/ui'
import { Button, Field } from '../../components'
import type { FirefoxHomepage, HomepageValues } from './app-preference'

export function FirefoxHomepageFields({
  manifest,
  draft,
  disabled,
  onChange,
}: {
  readonly manifest: FirefoxHomepage
  readonly draft: HomepageValues
  readonly disabled: boolean
  readonly onChange: (draft: HomepageValues) => void
}) {
  const lockedDefault = manifest.locked.defaultValue
  const lockedHint = [
    manifest.locked.help,
    lockedDefault === undefined
      ? undefined
      : `Manifest default: ${lockedDefault ? 'Yes' : 'No'}.`,
  ]
    .filter(Boolean)
    .join(' ')
  return (
    <fieldset disabled={disabled}>
      <legend>{manifest.group.title}</legend>
      {manifest.group.help ? <p>{manifest.group.help}</p> : null}
      <p>
        Only the homepage settings are available here. Unset fields are not
        sent. App versions are not checked by this form.
      </p>
      <Field
        id="firefox-homepage-url"
        label={manifest.url.title}
        hint={manifest.url.help}
      >
        <input
          value={draft.url}
          onChange={(event) => onChange({ ...draft, url: event.target.value })}
        />
      </Field>
      <fieldset>
        <legend>{manifest.additional.title}</legend>
        {manifest.additional.help ? <p>{manifest.additional.help}</p> : null}
        {draft.additional.map((entry, index) => (
          <div key={entry.id}>
            <Field
              id={`firefox-homepage-${entry.id}`}
              label={`Additional page ${index + 1}`}
            >
              <input
                value={entry.value}
                onChange={(event) =>
                  onChange({
                    ...draft,
                    additional: draft.additional.map((item) =>
                      item.id === entry.id
                        ? { ...item, value: event.target.value }
                        : item,
                    ),
                  })
                }
              />
            </Field>
            <Button
              size="sm"
              variant="secondary"
              onClick={() =>
                onChange({
                  ...draft,
                  additional: draft.additional.filter(
                    (item) => item.id !== entry.id,
                  ),
                })
              }
            >
              Remove page {index + 1}
            </Button>
          </div>
        ))}
        <Button
          size="sm"
          variant="secondary"
          onClick={() =>
            onChange({
              ...draft,
              additional: [
                ...draft.additional,
                { id: crypto.randomUUID(), value: '' },
              ],
            })
          }
        >
          Add additional page
        </Button>
      </fieldset>
      <Field
        id="firefox-homepage-start"
        label={manifest.start.title}
        hint={manifest.start.help}
      >
        <NativeSelect
          value={draft.start}
          onChange={(event) =>
            onChange({ ...draft, start: event.target.value })
          }
        >
          <option value="">Not set</option>
          {manifest.start.choices.map(({ value, title }) => (
            <option key={value} value={value}>
              {title}
            </option>
          ))}
        </NativeSelect>
      </Field>
      <Field
        id="firefox-homepage-locked"
        label={manifest.locked.title}
        hint={lockedHint || undefined}
      >
        <NativeSelect
          value={draft.locked}
          onChange={(event) => {
            const value = event.target.value
            if (value === '' || value === 'true' || value === 'false')
              onChange({ ...draft, locked: value })
          }}
        >
          <option value="">Not set</option>
          <option value="true">Yes</option>
          <option value="false">No</option>
        </NativeSelect>
      </Field>
    </fieldset>
  )
}
