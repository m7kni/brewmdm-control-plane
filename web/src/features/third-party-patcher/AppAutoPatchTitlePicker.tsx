import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import { Button, Field } from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import type { AppAutoPatchTitleSelection } from './third-party-patcher-api'

const catalogue = createOwnerApiClient().packageCatalogue

export interface PreviewTitleChoice extends AppAutoPatchTitleSelection {
  readonly displayName: string
}

export function AppAutoPatchTitlePicker({
  selected,
  maximum,
  disabled,
  onChange,
}: {
  readonly selected: readonly PreviewTitleChoice[]
  readonly maximum: number
  readonly disabled: boolean
  readonly onChange: (selection: readonly PreviewTitleChoice[]) => void
}) {
  const [draft, setDraft] = useState('')
  const [search, setSearch] = useState('')
  const { state, reload } = useConsoleQuery({
    key: search,
    load: () => catalogue.read(search),
  })
  const current =
    state.status === 'ready' && !state.refreshing ? state.data : null
  const options = (current?.items ?? []).flatMap((item) =>
    item.retiredAt === null &&
    item.deliveryRoute === 'patcher' &&
    item.patcherLabel !== null &&
    !selected.some(({ itemId }) => itemId === item.id)
      ? [
          {
            itemId: item.id,
            displayName: item.displayName,
            patcherLabel: item.patcherLabel,
            bundle: item.targetBundleIdentifier,
          },
        ]
      : [],
  )
  const full = selected.length >= maximum

  return (
    <fieldset className="flex flex-col gap-2">
      <legend>Catalogue titles (optional)</legend>
      <p>
        The preview checks each binding for update-only use. A title with
        reviewed definition files is updated where the app is installed and out
        of date, once App Auto-Patch is on the Mac. It is never installed on a
        Mac without it. The preview approves nothing.
      </p>
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(event) => {
          event.preventDefault()
          const next = draft.trim()
          if (next === search) reload()
          else setSearch(next)
        }}
      >
        <Field id="patcher-title-search" label="Find catalogue titles">
          <input
            type="search"
            value={draft}
            disabled={disabled}
            onChange={(event) => setDraft(event.currentTarget.value)}
          />
        </Field>
        <Button type="submit" variant="secondary" disabled={disabled}>
          Search catalogue
        </Button>
      </form>
      {state.status === 'error' || state.status === 'partial' ? (
        <p role="status">
          Could not read catalogue titles. Search again to retry.
        </p>
      ) : current === null ? (
        <p role="status">Reading catalogue titles…</p>
      ) : current.truncated ? (
        <p role="status">
          Some matches are hidden. Narrow the search by title or bundle ID.
        </p>
      ) : null}
      <Field id="patcher-title-add" label="Add a catalogue title">
        <NativeSelect
          value=""
          disabled={disabled || full || options.length === 0}
          onChange={(event) => {
            const item = options.find(
              ({ itemId }) => itemId === event.currentTarget.value,
            )
            if (item !== undefined) onChange([...selected, item])
          }}
        >
          <NativeSelectOption value="">
            {full
              ? 'Title limit reached'
              : current !== null && options.length === 0
                ? 'No available bound titles'
                : 'Select an update-only title'}
          </NativeSelectOption>
          {options.map(({ itemId, displayName, bundle }) => (
            <NativeSelectOption key={itemId} value={itemId}>
              {displayName} ({bundle})
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </Field>
      {selected.length === 0 ? null : (
        <ul aria-label="Selected catalogue titles">
          {selected.map(({ itemId, displayName, patcherLabel }) => (
            <li key={itemId}>
              {displayName} (<code>{patcherLabel}</code>){' '}
              <Button
                variant="ghost"
                size="sm"
                disabled={disabled}
                onClick={() =>
                  onChange(selected.filter((item) => item.itemId !== itemId))
                }
              >
                Remove {displayName}
              </Button>
            </li>
          ))}
        </ul>
      )}
    </fieldset>
  )
}
