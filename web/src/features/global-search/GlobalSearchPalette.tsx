import { consoleAction } from '../../lib/console-observation'
import {
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
} from 'react'
import { Button as PublishedButton, Input } from '@m7kni/ui'
import { createPortal } from 'react-dom'
import { useNavigate } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import type { ConsoleCapability } from '../../auth-client'
import { Button, Dialog, Icon } from '../../components'
import { consoleRoutes } from '../../app/route-manifest'
import { operatorPreferenceKey } from '../fleet/all-devices-model'
import {
  createDefaultBrowserGlobalSearch,
  pageSearchResults,
  rankGlobalSearchResults,
  readRecentGlobalSearchResults,
  settingSearchResults,
  storeRecentGlobalSearchResult,
  visibleRecentResults,
  type GlobalSearchResult,
} from './global-search-api'
import './global-search.css'

type GlobalSearch = ReturnType<typeof createDefaultBrowserGlobalSearch>
type SearchReply = Awaited<ReturnType<GlobalSearch>>
type SearchRun = {
  readonly recordCapabilities: readonly ConsoleCapability[]
  readonly limitedRecords: boolean
  readonly search: GlobalSearch
  readonly query: string
  readonly reply: SearchReply | null
  readonly continuing?: boolean
  readonly continuationFailed?: boolean
}
const noResults: readonly GlobalSearchResult[] = []

export type GlobalSearchPaletteProps = {
  readonly initiallyOpen?: boolean
  readonly keyboardShortcut?: boolean
  readonly search?: GlobalSearch
  readonly navigate?: (href: string) => void
  readonly storage?: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null
}

const defaultSearch = createDefaultBrowserGlobalSearch()

export function GlobalSearchPalette(props: GlobalSearchPaletteProps = {}) {
  const { sessionIdentity } = useCapabilities()
  // Each new session identity remounts the palette, so nothing typed or
  // fetched under one session survives into the next. The generation is state
  // adjusted while rendering, never a ref written during render.
  const [session, setSession] = useState({
    identity: sessionIdentity,
    generation: 0,
  })
  let current = session
  if (session.identity !== sessionIdentity) {
    current = { identity: sessionIdentity, generation: session.generation + 1 }
    setSession(current)
  }
  return <SessionPalette key={current.generation} {...props} />
}

function SessionPalette({
  initiallyOpen = false,
  keyboardShortcut = true,
  search = defaultSearch,
  navigate: navigateOverride,
  storage: storageOverride,
}: GlobalSearchPaletteProps = {}) {
  const routerNavigate = useNavigate()
  const { capabilities, hasCapability, deviceGroupScoped, sessionIdentity } =
    useCapabilities()
  // Record queries stay device-only when fleet.read is limited. This is
  // not the scope of unrelated page or editor grants.
  const limitedRecords =
    deviceGroupScoped ||
    (hasCapability('fleet.read') && !hasCapability('fleet.read', 'fleet'))
  const recordCapabilities = useMemo(
    () =>
      limitedRecords
        ? capabilities
        : capabilities.filter((key) => hasCapability(key, 'fleet')),
    [limitedRecords, capabilities, hasCapability],
  )
  const operator = operatorPreferenceKey(sessionIdentity)
  const [open, setOpen] = useState(initiallyOpen)
  const [query, setQuery] = useState('')
  const trimmedQuery = query.trim()
  const [run, setRun] = useState<SearchRun | null>(null)
  const [activeIndex, setActiveIndex] = useState(0)
  const [showRemoteRecents, setShowRemoteRecents] = useState(true)
  const requestGeneration = useRef(0)
  const continuing = useRef<number | null>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const listboxId = useId()
  const statusId = useId()
  const storage = resolveStorage(storageOverride)
  const [recent, setRecent] = useState(() =>
    readRecentGlobalSearchResults(storage, operator),
  )

  const close = () => {
    requestGeneration.current += 1
    setOpen(false)
    setQuery('')
    setRun(null)
    setActiveIndex(0)
  }

  useEffect(() => {
    if (!keyboardShortcut) return
    const onKeyDown = (event: KeyboardEvent) => {
      if (
        event.key.toLocaleLowerCase() !== 'k' ||
        (!event.metaKey && !event.ctrlKey)
      )
        return
      event.preventDefault()
      setRecent(readRecentGlobalSearchResults(storage, operator))
      requestGeneration.current += 1
      setRun(null)
      setOpen((current) => !current)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [keyboardShortcut, storage, operator])

  useLayoutEffect(() => {
    if (!open || trimmedQuery === '') return
    const generation = ++requestGeneration.current
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      if (requestGeneration.current !== generation) return
      const publish = (reply: SearchReply | null) => {
        if (requestGeneration.current === generation)
          setRun({
            recordCapabilities,
            limitedRecords,
            search,
            query: trimmedQuery,
            reply,
          })
      }
      const refuse = () => {
        if (requestGeneration.current !== generation) return
        publish(null)
        setShowRemoteRecents(false)
        requestGeneration.current += 1
        controller.abort()
      }
      void search(
        trimmedQuery,
        recordCapabilities,
        controller.signal,
        sessionIdentity,
        refuse,
        limitedRecords,
      ).then(publish, () => publish(null))
    }, 180)
    return () => {
      requestGeneration.current += 1
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [
    recordCapabilities,
    limitedRecords,
    open,
    search,
    sessionIdentity,
    trimmedQuery,
  ])

  const activeRun =
    open &&
    run?.recordCapabilities === recordCapabilities &&
    run.limitedRecords === limitedRecords &&
    run.search === search &&
    run.query === trimmedQuery
      ? run
      : null
  const reply = activeRun?.reply
  const remoteResults = reply?.results ?? noResults
  const unavailable = reply?.unavailable ?? []
  const incomplete = reply?.incomplete ?? []
  const loading = open && trimmedQuery !== '' && activeRun === null
  const failed = reply === null
  const loadMore = async () => {
    const generation = requestGeneration.current
    if (
      activeRun === null ||
      reply?.loadMoreDevices === undefined ||
      continuing.current === generation
    )
      return
    continuing.current = generation
    setRun({ ...activeRun, continuing: true })
    try {
      const page = await reply.loadMoreDevices()
      if (requestGeneration.current !== generation) return
      // Replace the device sources, not append: an agent row can supersede an enrolment.
      setRun({
        ...activeRun,
        continuationFailed: page.failed,
        reply: {
          ...reply,
          results: [
            ...reply.results.filter(
              ({ kind }) => kind !== 'device' && kind !== 'enrolment',
            ),
            ...page.results,
          ],
          unavailable: page.answered
            ? reply.unavailable.filter((kind) => kind !== 'device')
            : reply.unavailable,
          incomplete: [
            ...incomplete.filter((kind) => kind !== 'device'),
            ...(page.incomplete ? ['device' as const] : []),
          ],
          loadMoreDevices: page.loadMore,
        },
      })
      setActiveIndex(0)
    } catch {
      if (requestGeneration.current === generation)
        setRun({ ...activeRun, continuationFailed: true })
    } finally {
      if (continuing.current === generation) continuing.current = null
    }
  }

  const results = useMemo(() => {
    const visibleRecent =
      operator === null
        ? []
        : visibleRecentResults(recent, hasCapability, deviceGroupScoped).filter(
            // Cached records have not been checked against current group membership.
            ({ kind, id }) =>
              (showRemoteRecents && !limitedRecords) ||
              kind === 'page' ||
              (kind === 'setting' && !id.startsWith('runtime:')),
          )
    if (query.trim() === '') return visibleRecent
    const pages = pageSearchResults(
      query,
      consoleRoutes,
      hasCapability,
      deviceGroupScoped,
    )
    const settings = settingSearchResults(
      query,
      hasCapability,
      pages,
      deviceGroupScoped,
    )
    return rankGlobalSearchResults(
      [
        ...visibleRecentResults(remoteResults, hasCapability, limitedRecords),
        ...pages,
        ...settings,
      ],
      visibleRecent,
    )
  }, [
    hasCapability,
    limitedRecords,
    deviceGroupScoped,
    operator,
    query,
    recent,
    remoteResults,
    showRemoteRecents,
  ])
  useEffect(() => {
    if (open) consoleAction('search.open')
  }, [open])
  const empty = open && !!reply && trimmedQuery !== '' && results.length === 0
  useEffect(() => {
    if (empty) consoleAction('search.empty')
  }, [empty])
  const boundedActiveIndex = Math.min(
    activeIndex,
    Math.max(results.length - 1, 0),
  )

  const choose = (result: GlobalSearchResult) => {
    consoleAction('search.select')
    storeRecentGlobalSearchResult(storage, operator, result)
    setRecent(readRecentGlobalSearchResults(storage, operator))
    close()
    ;(navigateOverride ?? routerNavigate)(result.href)
  }
  const onInputKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'ArrowDown') {
      event.preventDefault()
      setActiveIndex((current) =>
        Math.min(current + 1, Math.max(results.length - 1, 0)),
      )
    } else if (event.key === 'ArrowUp') {
      event.preventDefault()
      setActiveIndex((current) => Math.max(current - 1, 0))
    } else if (
      event.key === 'Enter' &&
      results[boundedActiveIndex] !== undefined
    ) {
      event.preventDefault()
      choose(results[boundedActiveIndex])
    }
  }

  return (
    <>
      <PublishedButton
        className="global-search__trigger bg-popover"
        variant="outline"
        type="button"
        onClick={() => {
          setRecent(readRecentGlobalSearchResults(storage, operator))
          setOpen(true)
        }}
        aria-haspopup="dialog"
      >
        <Icon name="search" size={18} /> Search <kbd>⌘K</kbd>
      </PublishedButton>
      {typeof document === 'undefined'
        ? searchDialog()
        : createPortal(searchDialog(), document.body)}
    </>
  )

  function searchDialog() {
    return (
      <Dialog
        dirty={false}
        open={open}
        title="Search BrewMDM"
        onClose={close}
        initialFocusRef={inputRef}
        backdropClassName="global-search__backdrop"
      >
        <div className="global-search">
          <label htmlFor={`${listboxId}-input`}>
            Search devices, packages, groups, operations, and pages
          </label>
          <Input
            ref={inputRef}
            id={`${listboxId}-input`}
            type="search"
            role="combobox"
            aria-autocomplete="list"
            aria-controls={listboxId}
            aria-describedby={statusId}
            aria-expanded="true"
            aria-activedescendant={
              results[boundedActiveIndex] === undefined
                ? undefined
                : `${listboxId}-option-${boundedActiveIndex}`
            }
            value={query}
            onChange={(event) => {
              const next = event.target.value
              const nextQuery = next.trim()
              if (nextQuery !== trimmedQuery) {
                // Drop both the previous results and any in-flight response.
                requestGeneration.current += 1
                setRun(null)
              }
              setQuery(next)
              setActiveIndex(0)
            }}
            onKeyDown={onInputKeyDown}
          />
          <p className="global-search__hint">
            Use ↑ and ↓ to choose, Enter to open, and Escape to close. Ctrl-K
            also opens search.
          </p>
          <p
            id={statusId}
            className="global-search__status"
            role="status"
            aria-live="polite"
          >
            {loading
              ? 'Searching…'
              : failed
                ? 'Search is temporarily unavailable.'
                : `${results.length} result${results.length === 1 ? '' : 's'}${unavailable.length ? `. Some results are unavailable: ${unavailable.join(', ')}.` : ''}${incomplete.length ? `. Some ${incomplete.join(', ')} results may be missing because a source is incomplete.` : ''}${activeRun?.continuationFailed ? ' A device source could not be loaded.' : ''}`}
          </p>
          <div
            className="global-search__results"
            id={listboxId}
            role="listbox"
            aria-label="Search results"
          >
            {results.map((result, index) => (
              <button
                key={`${result.kind}:${result.id}`}
                id={`${listboxId}-option-${index}`}
                className={
                  index === boundedActiveIndex
                    ? 'global-search__result global-search__result--active'
                    : 'global-search__result'
                }
                type="button"
                role="option"
                aria-selected={index === boundedActiveIndex}
                onMouseEnter={() => setActiveIndex(index)}
                onClick={() => choose(result)}
              >
                <span className="global-search__result-heading">
                  <strong>{result.label}</strong>
                  <span>{result.recent ? 'Recent' : result.kind}</span>
                </span>
                <span>{result.description}</span>
              </button>
            ))}
          </div>
          {reply?.loadMoreDevices === undefined ? null : (
            <Button
              variant="secondary"
              disabled={activeRun?.continuing}
              onClick={() => void loadMore()}
            >
              {activeRun?.continuing
                ? 'Loading devices…'
                : activeRun?.continuationFailed ||
                    unavailable.includes('device')
                  ? 'Retry device search'
                  : 'Load more devices'}
            </Button>
          )}
          {!loading && !failed && results.length === 0 ? (
            <p className="global-search__empty">
              {query.trim() === ''
                ? 'Start typing to search, or open a recent result.'
                : incomplete.length > 0
                  ? 'No matches in the results loaded so far.'
                  : 'No results match this search.'}
            </p>
          ) : null}
        </div>
      </Dialog>
    )
  }
}

function resolveStorage(
  override:
    Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null | undefined,
): Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null {
  if (override !== undefined) return override
  if (typeof window === 'undefined') return null
  try {
    return window.localStorage
  } catch {
    return null
  }
}
