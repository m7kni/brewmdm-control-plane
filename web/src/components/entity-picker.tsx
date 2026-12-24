import { useId, useMemo, useRef, useState } from 'react'

import { Button } from './button'
import './entity-picker.css'

export type EntityPickerKind = 'device' | 'group' | 'package'

export type EntityPickerOption =
  | {
      readonly kind: 'device'
      readonly identifier: string
      readonly name: string
      readonly serialNumber: string | null
      readonly status?: string
      readonly context?: string
    }
  | {
      readonly kind: 'group'
      readonly identifier: string
      readonly name: string
      readonly memberCount: number | null
      readonly context?: string
    }
  | {
      readonly kind: 'package'
      readonly identifier: string
      readonly identity: string
      readonly packageKind: string
      readonly context?: string
    }

export type IdentifierValidator = (identifier: string) => string | null

export interface IdentifierValidationError {
  readonly identifier: string
  readonly message: string
}

export interface PastedIdentifierResult {
  readonly identifiers: readonly string[]
  readonly errors: readonly IdentifierValidationError[]
}

export interface EntityPickerProps {
  readonly id?: string
  readonly label: string
  readonly entityKind: EntityPickerKind
  readonly options: readonly EntityPickerOption[]
  readonly selectedIdentifiers: readonly string[]
  readonly onChange: (identifiers: readonly string[]) => void
  readonly validateIdentifier: IdentifierValidator
  readonly disabled?: boolean
  readonly emptyMessage?: string
  readonly selectionLimit?: number
  readonly allowPaste?: boolean
  readonly pasteDraft?: {
    readonly value: string
    readonly onChange: (value: string) => void
  }
  /** Names for selections that `options` does not hold. They are not offered. */
  readonly selectedOptions?: readonly EntityPickerOption[]
  /**
   * The caller searches on the server, so every option is shown as given.
   * `status` replaces the result count and must say when more options exist.
   */
  readonly serverSearch?: {
    readonly query: string
    readonly onQueryChange: (query: string) => void
    readonly status: string
  }
}

const entityLanguage = {
  device: {
    plural: 'devices',
    searchHint: 'Search devices by name, serial number, or ID.',
  },
  group: {
    plural: 'groups',
    searchHint: 'Search groups by name or ID.',
  },
  package: {
    plural: 'packages',
    searchHint: 'Search packages by identity, kind, or ID.',
  },
} as const

// A fleet can hold thousands of devices. Drawing a row and a chip for each one
// stalls the page, so the list stops here and search narrows it. A caller that
// searches on the server adds rows a page at a time, so those are all drawn.
const drawnEntries = 200

export function EntityPicker({
  id,
  label,
  entityKind,
  options,
  selectedIdentifiers,
  onChange,
  validateIdentifier,
  disabled = false,
  emptyMessage,
  selectionLimit,
  allowPaste = true,
  pasteDraft,
  selectedOptions,
  serverSearch,
}: EntityPickerProps) {
  const generatedId = useId()
  const pickerId = id ?? `entity-picker-${generatedId}`
  const searchId = `${pickerId}-search`
  const searchHintId = `${pickerId}-search-hint`
  const resultsStatusId = `${pickerId}-results-status`
  const pasteId = `${pickerId}-paste`
  const pasteErrorId = `${pickerId}-paste-errors`
  const [localQuery, setLocalQuery] = useState('')
  const query = serverSearch?.query ?? localQuery
  const setQuery = serverSearch?.onQueryChange ?? setLocalQuery
  const localSearch = serverSearch === undefined ? query : ''
  const [localPasteValue, setLocalPasteValue] = useState('')
  const pasteValue = pasteDraft?.value ?? localPasteValue
  const setPasteValue = pasteDraft?.onChange ?? setLocalPasteValue
  const pasteInput = useRef<HTMLTextAreaElement>(null)
  const [pasteErrors, setPasteErrors] = useState<
    readonly IdentifierValidationError[]
  >([])
  const visibleOptions = useMemo(
    () =>
      searchEntityOptions(
        options.filter((option) => option.kind === entityKind),
        localSearch,
      ),
    [entityKind, localSearch, options],
  )
  const optionByKindAndIdentifier = useMemo(
    () =>
      new Map(
        [...(selectedOptions ?? []), ...options].map((option) => [
          `${option.kind}:${option.identifier}`,
          option,
        ]),
      ),
    [options, selectedOptions],
  )
  const selected = useMemo(
    () => new Set(selectedIdentifiers),
    [selectedIdentifiers],
  )
  const drawnOptions =
    serverSearch === undefined
      ? visibleOptions.slice(0, drawnEntries)
      : visibleOptions
  const language = entityLanguage[entityKind]
  // The caller's empty message describes a list with nothing in it; a search
  // that matches nothing in a list that has entries says so instead.
  const hasEntries = options.some((option) => option.kind === entityKind)

  function updateSelection(identifier: string, selected: boolean) {
    if (selected) {
      if (!selectedIdentifiers.includes(identifier))
        onChange(
          selectionLimit === 1
            ? [identifier]
            : [...selectedIdentifiers, identifier],
        )
      return
    }
    onChange(selectedIdentifiers.filter((item) => item !== identifier))
  }

  function applyPastedIdentifiers() {
    const result = parsePastedIdentifiers(pasteValue, validateIdentifier)
    setPasteErrors(result.errors)
    if (result.errors.length !== 0) return
    if (result.identifiers.length === 0) {
      finishPaste()
      return
    }
    if (selectionLimit === 1 && result.identifiers.length > 1) {
      setPasteErrors([
        { identifier: pasteValue, message: 'Choose one identifier.' },
      ])
      return
    }
    onChange(
      selectionLimit === 1
        ? result.identifiers
        : [...new Set([...selectedIdentifiers, ...result.identifiers])],
    )
    finishPaste()
  }

  function finishPaste() {
    // Clearing the draft disables its action button. Keep focus in the picker
    // before that happens so drawer Escape/Tab handling remains reachable.
    pasteInput.current?.focus()
    setPasteValue('')
  }

  return (
    <fieldset className="ui-entity-picker" disabled={disabled}>
      <legend>{label}</legend>
      <label htmlFor={searchId}>Search {language.plural}</label>
      <input
        id={searchId}
        type="search"
        value={query}
        aria-describedby={`${searchHintId} ${resultsStatusId}`}
        onChange={(event) => setQuery(event.currentTarget.value)}
      />
      <p id={searchHintId}>{language.searchHint}</p>
      <p id={resultsStatusId} aria-live="polite">
        {serverSearch?.status ??
          `${visibleOptions.length} result${visibleOptions.length === 1 ? '' : 's'} available.`}
      </p>
      {visibleOptions.length === 0 && serverSearch !== undefined ? (
        emptyMessage === undefined ? null : (
          <p>{emptyMessage}</p>
        )
      ) : visibleOptions.length === 0 ? (
        <p>
          {hasEntries || emptyMessage === undefined
            ? `No ${language.plural} match this search.`
            : emptyMessage}
        </p>
      ) : (
        <div className="ui-entity-picker__results">
          <table aria-label={`${label} results`}>
            <thead>
              <tr>
                <th scope="col">Select</th>
                <th scope="col">Name</th>
                <th scope="col">Status / membership</th>
              </tr>
            </thead>
            <tbody>
              {drawnOptions.map((option) => {
                const presentation = entityOptionPresentation(option)
                return (
                  <tr key={`${option.kind}:${option.identifier}`}>
                    <td>
                      <input
                        aria-label={`Select ${presentation.label}`}
                        type="checkbox"
                        checked={selected.has(option.identifier)}
                        onChange={(event) =>
                          updateSelection(
                            option.identifier,
                            event.currentTarget.checked,
                          )
                        }
                      />
                    </td>
                    <th scope="row">{presentation.label}</th>
                    <td>
                      {presentation.context}
                      <details>
                        <summary>Identifier</summary>
                        <code>{option.identifier}</code>
                      </details>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      {drawnOptions.length === visibleOptions.length ? null : (
        <p>The first {drawnEntries} are listed. Search to find the others.</p>
      )}
      <p>
        Selected: {selectedIdentifiers.length} {language.plural}.
      </p>
      {selectedIdentifiers.length === 0 ? null : (
        <ul
          className="ui-entity-picker__chips"
          aria-label={`Selected ${language.plural}`}
        >
          {selectedIdentifiers.slice(0, drawnEntries).map((identifier) => {
            const option = optionByKindAndIdentifier.get(
              `${entityKind}:${identifier}`,
            )
            return (
              <li key={identifier}>
                {option === undefined
                  ? `Unknown ${entityKind} (${identifier})`
                  : entityOptionPresentation(option).label}{' '}
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => updateSelection(identifier, false)}
                >
                  Remove{' '}
                  {option === undefined ? identifier : optionLabel(option)}
                </Button>
              </li>
            )
          })}
        </ul>
      )}
      {selectedIdentifiers.length <= drawnEntries ? null : (
        <p>The first {drawnEntries} selected are listed.</p>
      )}
      {!allowPaste ? null : (
        <details>
          <summary>Paste identifiers</summary>
          <label htmlFor={pasteId}>
            {`Paste ${language.plural} separated by commas or whitespace`}
          </label>
          <textarea
            ref={pasteInput}
            id={pasteId}
            value={pasteValue}
            aria-invalid={pasteErrors.length === 0 ? undefined : true}
            aria-describedby={
              pasteErrors.length === 0 ? undefined : pasteErrorId
            }
            onChange={(event) => {
              setPasteValue(event.currentTarget.value)
              setPasteErrors([])
            }}
          />
          {pasteErrors.length === 0 ? null : (
            <div id={pasteErrorId} role="alert">
              <p>No identifiers were added. Correct every invalid value:</p>
              <ul>
                {pasteErrors.map((error) => (
                  <li key={`${error.identifier}:${error.message}`}>
                    <code>{error.identifier}</code>: {error.message}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <Button
            variant="secondary"
            onClick={applyPastedIdentifiers}
            disabled={pasteValue.trim() === ''}
          >
            Validate and add
          </Button>
        </details>
      )}
    </fieldset>
  )
}

export function searchEntityOptions(
  options: readonly EntityPickerOption[],
  query: string,
): readonly EntityPickerOption[] {
  const terms = query.trim().toLocaleLowerCase().split(/\s+/).filter(Boolean)
  if (terms.length === 0) return options
  return options.filter((option) => {
    const haystack = entityOptionSearchText(option).toLocaleLowerCase()
    return terms.every((term) => haystack.includes(term))
  })
}

export function parsePastedIdentifiers(
  value: string,
  validateIdentifier: IdentifierValidator,
): PastedIdentifierResult {
  const identifiers = [
    ...new Set(
      value
        .split(/[\s,]+/)
        .map((identifier) => identifier.trim())
        .filter(Boolean),
    ),
  ]
  const errors = identifiers.flatMap((identifier) => {
    const message = validateIdentifier(identifier)
    return message === null ? [] : [{ identifier, message }]
  })
  return {
    identifiers: errors.length === 0 ? identifiers : [],
    errors,
  }
}

export function validateUUIDIdentifier(identifier: string): string | null {
  return /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(identifier)
    ? null
    : 'Enter a canonical UUID.'
}

function optionLabel(option: EntityPickerOption): string {
  switch (option.kind) {
    case 'device':
    case 'group':
      return option.name
    case 'package':
      return option.identity
  }
}

function entityOptionPresentation(option: EntityPickerOption): {
  readonly label: string
  readonly context: string
} {
  const suffix = option.context === undefined ? '' : ` · ${option.context}`
  switch (option.kind) {
    case 'device':
      return {
        label: option.name,
        context: `${
          option.serialNumber === null
            ? 'Serial unavailable'
            : `Serial ${option.serialNumber}`
        } · ${option.status ?? 'Status unavailable'}${suffix}`,
      }
    case 'group':
      return {
        label: option.name,
        context: `${option.memberCount === null ? 'Membership unavailable' : `${option.memberCount} member${option.memberCount === 1 ? '' : 's'}`}${suffix}`,
      }
    case 'package':
      return {
        label: option.identity,
        context: `${option.packageKind} · ID ${option.identifier}${suffix}`,
      }
  }
}

function entityOptionSearchText(option: EntityPickerOption): string {
  const presentation = entityOptionPresentation(option)
  return `${presentation.label} ${presentation.context} ${option.identifier}`
}
