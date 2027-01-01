import { useState } from 'react'
import { Input } from '@m7kni/ui'

import { actionClassName } from './action-class-name'
import { Button } from './button'
import { Field } from './field'
import './saved-views-menu.css'

export type SavedViewEntry = {
  readonly name: string
  readonly query: string
  readonly shared?: boolean
}

/** What a list whose views the server holds adds to the menu. */
export type SavedViewSharing<View extends SavedViewEntry> = {
  readonly canShare: boolean
  readonly sharedViews: readonly SavedViewEntry[]
  readonly onShare: (view: View) => void
  readonly offerUpload: boolean
  readonly onUpload: () => void
  readonly onDeclineUpload: () => void
}

/** The one saved-views control: a toolbar menu to save, open and delete. */
export function SavedViewsMenu<View extends SavedViewEntry>({
  id,
  menuGroup,
  views,
  currentName = null,
  limits,
  ready = true,
  busy = false,
  unavailable = false,
  notice = '',
  sharing,
  name,
  onNameChange,
  onSave,
  onOpen,
  onDelete,
}: {
  readonly id: string
  /** Menus of one toolbar share a group, so that one is open at a time. */
  readonly menuGroup?: string
  readonly views: readonly View[]
  readonly currentName?: string | null
  readonly limits?: { readonly views: number; readonly nameBytes: number }
  readonly ready?: boolean
  readonly busy?: boolean
  readonly unavailable?: boolean
  readonly notice?: string
  readonly sharing?: SavedViewSharing<View>
  readonly name: string
  readonly onNameChange: (name: string) => void
  readonly onSave: () => void | Promise<void>
  readonly onOpen: (view: SavedViewEntry) => void
  readonly onDelete: (view: View) => void
}) {
  const trimmedName = name.trim()
  let whyNotSave: string | undefined
  if (busy) whyNotSave = 'Wait for the current change to finish.'
  else if (limits !== undefined && views.length >= limits.views)
    whyNotSave = 'Delete a saved view before adding another.'
  else if (trimmedName === '') whyNotSave = 'Enter a name to save this view.'
  else if (
    limits !== undefined &&
    new TextEncoder().encode(trimmedName).length > limits.nameBytes
  )
    whyNotSave = 'Use a shorter name.'
  else if (views.some((view) => view.name === trimmedName))
    whyNotSave = 'A saved view already has that name.'
  const sharedViews = sharing?.sharedViews ?? []
  return (
    <details data-console-menu className="console-saved-views" name={menuGroup}>
      <summary
        className={actionClassName({
          variant: 'outline',
          className: 'cursor-pointer whitespace-nowrap',
        })}
      >
        Saved views
      </summary>
      <div className="console-saved-views__menu">
        <p className="console-saved-views__title">Saved views</p>
        {notice !== '' ? <p role="status">{notice}</p> : null}
        {!ready ? (
          <p role="status">
            {unavailable
              ? 'Saved views are unavailable. Use Refresh to try again.'
              : 'Loading saved views…'}
          </p>
        ) : (
          <>
            {sharing?.offerUpload ? (
              <>
                <p>
                  Upload your views and column choices from this browser.
                  Existing server views with the same name and your server
                  column choices stay as they are.
                </p>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={busy}
                  onClick={sharing.onUpload}
                >
                  Upload browser preferences
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={busy}
                  onClick={sharing.onDeclineUpload}
                >
                  Don't upload
                </Button>
              </>
            ) : null}
            <Field id={id} label="Save current view as">
              <Input
                id={id}
                maxLength={limits?.nameBytes}
                value={name}
                onChange={(event) => onNameChange(event.target.value)}
              />
            </Field>
            <Button
              variant="secondary"
              size="sm"
              disabled={whyNotSave !== undefined}
              disabledReason={whyNotSave}
              onClick={() => void onSave()}
            >
              Save view
            </Button>
          </>
        )}
        {sharing?.canShare && views.length > 0 ? (
          <p className="console-saved-views__note">
            Sharing publishes a view's name, filters (including search text) and
            columns to admins. It does not grant device access.
          </p>
        ) : null}
        {ready && views.length === 0 ? (
          <p className="console-saved-views__note">No saved views yet.</p>
        ) : views.length > 0 ? (
          <ul className="console-saved-views__list" aria-label="Saved views">
            {views.map((view) => (
              <li key={view.name} className="console-saved-views__item">
                <Button
                  variant="ghost"
                  size="sm"
                  aria-current={view.name === currentName ? 'true' : undefined}
                  onClick={() => onOpen(view)}
                >
                  {view.name}
                </Button>
                {sharing !== undefined && (sharing.canShare || view.shared) ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={busy}
                    onClick={() => sharing.onShare(view)}
                  >
                    {view.shared
                      ? `Unshare ${view.name}`
                      : `Share ${view.name} with admins`}
                  </Button>
                ) : null}
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={busy}
                  onClick={() => onDelete(view)}
                >
                  {`Delete ${view.name}`}
                </Button>
              </li>
            ))}
          </ul>
        ) : null}
        {sharedViews.length > 0 ? (
          <>
            <p className="console-saved-views__title">Shared with admins</p>
            <ul
              className="console-saved-views__list"
              aria-label="Shared with admins"
            >
              {sharedViews.map((view) => (
                <li
                  key={JSON.stringify([view.name, view.query])}
                  className="console-saved-views__item"
                >
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => onOpen(view)}
                  >
                    {view.name}
                  </Button>
                </li>
              ))}
            </ul>
          </>
        ) : null}
      </div>
    </details>
  )
}

function readBrowserViews(storageKey: string): readonly SavedViewEntry[] {
  if (typeof window === 'undefined') return []
  try {
    const parsed: unknown = JSON.parse(
      window.localStorage.getItem(storageKey) ?? '[]',
    )
    if (!Array.isArray(parsed)) return []
    return parsed.flatMap((candidate) => {
      if (
        candidate === null ||
        typeof candidate !== 'object' ||
        typeof (candidate as SavedViewEntry).name !== 'string' ||
        typeof (candidate as SavedViewEntry).query !== 'string'
      )
        return []
      const { name, query } = candidate as SavedViewEntry
      return name.trim() === '' ? [] : [{ name: name.trim(), query }]
    })
  } catch {
    return []
  }
}

/** False when this browser refused to store the views. */
function writeBrowserViews(
  storageKey: string,
  views: readonly SavedViewEntry[],
): boolean {
  try {
    window.localStorage.setItem(storageKey, JSON.stringify(views))
    return true
  } catch {
    return false
  }
}

/** The view on screen: the one last chosen, or any with this query. */
export function openSavedView(
  views: readonly SavedViewEntry[],
  query: string,
  chosen: string | null,
): SavedViewEntry | null {
  return (
    views.find((view) => view.name === chosen && view.query === query) ??
    views.find((view) => view.query === query) ??
    null
  )
}

/**
 * The menu for views that live in this browser. Saving names the current query
 * string; opening one hands its query back.
 */
export function BrowserSavedViewsMenu({
  id,
  storageKey,
  query,
  onOpen,
}: {
  readonly id: string
  readonly storageKey: string
  readonly query: string
  readonly onOpen: (query: string) => void
}) {
  const [views, setViews] = useState(() => readBrowserViews(storageKey))
  const [name, setName] = useState('')
  const [chosen, setChosen] = useState<string | null>(null)
  const [stored, setStored] = useState(true)
  const keep = (next: readonly SavedViewEntry[]) => {
    setStored(writeBrowserViews(storageKey, next))
    setViews(next)
  }
  return (
    <SavedViewsMenu
      id={id}
      views={views}
      currentName={openSavedView(views, query, chosen)?.name ?? null}
      notice={
        stored
          ? ''
          : 'This browser did not store the change. It lasts until you leave this page.'
      }
      name={name}
      onNameChange={setName}
      onSave={() => {
        keep([...views, { name: name.trim(), query }])
        setChosen(name.trim())
        setName('')
      }}
      onOpen={(view) => {
        setChosen(view.name)
        onOpen(view.query)
      }}
      onDelete={(view) => keep(views.filter((item) => item.name !== view.name))}
    />
  )
}
