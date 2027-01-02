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
import { Button, Dialog, Icon, Timestamp } from '../../components'
import { consoleRoutes } from '../../app/route-manifest'
import {
  type DeviceReviewIntent,
  deviceReviewActions,
  searchDeviceAction,
} from '../device-record/device-action-intent'
import { operatorPreferenceKey } from '../fleet/all-devices-model'
import {
  createDefaultBrowserGlobalSearch,
  deviceSearchStatusLabels,
  limitGlobalSearchResults,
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
  readonly review?: DeviceReviewIntent['action']
  readonly attempt: number
  readonly reply: SearchReply | null
  readonly continuing?: boolean
  readonly continuationFailed?: boolean
}
const noResults: readonly GlobalSearchResult[] = []
const fileVaultFailures: GlobalSearchResult = {
  kind: 'page',
  id: 'filevault-off-fleet',
  label: 'Macs with FileVault off',
  description: 'All devices · macOS · FileVault check failing',
  href: '/devices?platform=macos&compliance=posture.storage-encryption%3Afailing',
}

function resultKey({ kind, id }: GlobalSearchResult) {
  return `${kind}:${id}`
}

export type GlobalSearchPaletteProps = {
  readonly initiallyOpen?: boolean
  readonly keyboardShortcut?: boolean
  readonly search?: GlobalSearch
  readonly navigate?: (
    href: string,
    review?: DeviceReviewIntent & { id: string },
  ) => void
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
  const {
    appleMDMDisabled,
    capabilities,
    hasCapability,
    deviceGroupScoped,
    sessionIdentity,
  } = useCapabilities()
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
  const requestedAction = searchDeviceAction(trimmedQuery)
  const review =
    !appleMDMDisabled &&
    hasCapability('fleet.read') &&
    requestedAction &&
    hasCapability(deviceReviewActions[requestedAction.action].capability)
      ? requestedAction.action
      : undefined
  const lookup = review === undefined ? trimmedQuery : requestedAction!.target
  const currentCapabilities =
    review === undefined ? recordCapabilities : capabilities
  const showFileVault =
    !appleMDMDisabled &&
    !limitedRecords &&
    hasCapability('fleet.read', 'fleet') &&
    /^file\s*vault$/iu.test(trimmedQuery)
  const [run, setRun] = useState<SearchRun | null>(null)
  const [selectedKey, setSelectedKey] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)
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
    setSelectedKey(null)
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
      setQuery('')
      setSelectedKey(null)
      setOpen((current) => !current)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [keyboardShortcut, storage, operator])

  useLayoutEffect(() => {
    if (!open || lookup === '') return
    const generation = ++requestGeneration.current
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      if (requestGeneration.current !== generation) return
      const publish = (reply: SearchReply | null) => {
        if (requestGeneration.current === generation)
          setRun({
            recordCapabilities: currentCapabilities,
            limitedRecords,
            search,
            query: lookup,
            review,
            attempt,
            reply,
          })
      }
      const refuse = () => {
        if (requestGeneration.current !== generation) return
        publish(null)
        setSelectedKey(null)
        setShowRemoteRecents(false)
        requestGeneration.current += 1
        controller.abort()
      }
      void search(
        lookup,
        currentCapabilities,
        controller.signal,
        sessionIdentity,
        refuse,
        limitedRecords,
        review,
      ).then(publish, () => publish(null))
    }, 180)
    return () => {
      requestGeneration.current += 1
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [
    attempt,
    currentCapabilities,
    limitedRecords,
    lookup,
    open,
    review,
    search,
    sessionIdentity,
  ])

  const activeRun =
    open &&
    run?.recordCapabilities === currentCapabilities &&
    run.limitedRecords === limitedRecords &&
    run.search === search &&
    run.review === review &&
    run.query === lookup
      ? run
      : null
  const reply = activeRun?.reply
  const remoteResults = reply?.results ?? noResults
  const unavailable = reply?.unavailable ?? []
  const incomplete = reply?.incomplete ?? []
  const loading = open && lookup !== '' && activeRun === null
  const retrying = activeRun !== null && activeRun.attempt !== attempt
  const failed = reply === null
  const partial =
    unavailable.length > 0 ||
    incomplete.length > 0 ||
    activeRun?.continuationFailed === true
  const deviceRetry =
    reply?.deviceFailed === true || activeRun?.continuationFailed === true
  const canContinue = reply?.loadMoreDevices !== undefined
  const reviewPending = review !== undefined && reply?.reviewPending === true
  const retrySearch =
    failed ||
    (partial &&
      (!canContinue ||
        unavailable.some((kind) => kind !== 'device') ||
        incomplete.some((kind) => kind !== 'device')))
  const retry = () => {
    requestGeneration.current += 1
    setAttempt((current) => current + 1)
  }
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
          deviceFailed: page.failed,
          reviewPending: page.reviewPending,
          loadMoreDevices: page.loadMore,
        },
      })
    } catch {
      if (requestGeneration.current === generation)
        setRun({ ...activeRun, continuationFailed: true })
    } finally {
      if (continuing.current === generation) continuing.current = null
    }
  }

  const results = useMemo(() => {
    if (review !== undefined)
      return limitGlobalSearchResults(
        remoteResults.filter((result) => result.review?.action === review),
      )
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
    const ranked = limitGlobalSearchResults(
      rankGlobalSearchResults(
        [
          ...visibleRecentResults(remoteResults, hasCapability, limitedRecords),
          ...pages,
          ...settings,
        ],
        visibleRecent,
        query,
      ),
    )
    return showFileVault ? [fileVaultFailures, ...ranked] : ranked
  }, [
    hasCapability,
    limitedRecords,
    deviceGroupScoped,
    operator,
    query,
    recent,
    remoteResults,
    review,
    showFileVault,
    showRemoteRecents,
  ])
  useEffect(() => {
    if (open) consoleAction('search.open')
  }, [open])
  const empty =
    open &&
    !!reply &&
    !partial &&
    !retrying &&
    trimmedQuery !== '' &&
    results.length === 0
  useEffect(() => {
    if (empty) consoleAction('search.empty')
  }, [empty, trimmedQuery])
  const selectedIndex =
    selectedKey === null
      ? -1
      : results.findIndex((result) => resultKey(result) === selectedKey)
  // Bind Enter to the first result the operator sees for this query, even
  // before the remote sources answer. Device actions still require a choice.
  const first = results[0]
  if (open && review === undefined && selectedKey === null && first) {
    setSelectedKey(resultKey(first))
  }
  const activeIndex = selectedIndex
  const selectedResult = results[activeIndex]
  const lostSelection = selectedKey !== null && selectedResult === undefined
  useLayoutEffect(() => {
    if (open && activeIndex >= 0)
      document
        .getElementById(`${listboxId}-option-${activeIndex}`)
        ?.scrollIntoView({ block: 'nearest' })
  }, [activeIndex, listboxId, open, selectedKey])
  const resultCount = `${results.length} result${results.length === 1 ? '' : 's'}`
  const partialCount =
    review === undefined || results.length > 0
      ? resultCount
      : reviewPending
        ? 'No eligible devices confirmed yet'
        : 'No eligible devices confirmed'

  const choose = (result: GlobalSearchResult) => {
    consoleAction('search.select')
    if (result.review === undefined && result !== fileVaultFailures) {
      storeRecentGlobalSearchResult(storage, operator, result)
      setRecent(readRecentGlobalSearchResults(storage, operator))
    }
    close()
    const review = result.review
      ? { ...result.review, id: crypto.randomUUID() }
      : undefined
    if (navigateOverride) navigateOverride(result.href, review)
    else
      void routerNavigate(
        result.href,
        review ? { state: { deviceReview: review } } : undefined,
      )
  }
  const onInputKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault()
      const step = event.key === 'ArrowDown' ? 1 : -1
      const next =
        results[Math.min(Math.max(activeIndex + step, 0), results.length - 1)]
      if (next !== undefined) setSelectedKey(resultKey(next))
    } else if (event.key === 'Enter' && selectedResult !== undefined) {
      event.preventDefault()
      choose(selectedResult)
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
              selectedResult === undefined
                ? undefined
                : `${listboxId}-option-${activeIndex}`
            }
            value={query}
            onChange={(event) => {
              const next = event.target.value
              const nextQuery = next.trim()
              if (nextQuery !== trimmedQuery) {
                // Drop both the previous results and any in-flight response.
                requestGeneration.current += 1
                setRun(null)
                setSelectedKey(null)
              }
              setQuery(next)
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
            {review !== undefined && lookup === ''
              ? 'Which device?'
              : loading || retrying
                ? 'Searching…'
                : failed
                  ? 'Search is temporarily unavailable.'
                  : partial
                    ? `${partialCount}. ${reviewPending ? 'More devices can be checked.' : 'Some results may be missing.'}`
                    : resultCount}
            {lostSelection && results.length > 0
              ? ' The previous match is no longer available. Choose another result.'
              : null}
          </p>
          <div
            className="global-search__results"
            id={listboxId}
            role="listbox"
            aria-label="Search results"
          >
            {results.map((result, index) => (
              <button
                key={resultKey(result)}
                id={`${listboxId}-option-${index}`}
                className={
                  index === activeIndex
                    ? 'global-search__result global-search__result--active'
                    : 'global-search__result'
                }
                type="button"
                role="option"
                aria-selected={index === activeIndex}
                onMouseMove={() => setSelectedKey(resultKey(result))}
                onClick={() => choose(result)}
              >
                <span className="global-search__result-heading">
                  <strong>{result.label}</strong>
                  <span>{result.recent ? 'Recent' : result.kind}</span>
                </span>
                <span>{result.description}</span>
                {result.deviceStatus === undefined ? null : (
                  <span>
                    {deviceSearchStatusLabels[result.deviceStatus]} · Last seen{' '}
                    {result.lastSeenAt == null ? (
                      'unavailable'
                    ) : (
                      <Timestamp
                        value={{ kind: 'rfc3339', value: result.lastSeenAt }}
                      />
                    )}
                  </span>
                )}
              </button>
            ))}
          </div>
          {retrySearch ? (
            <Button
              variant="secondary"
              disabled={retrying || activeRun?.continuing}
              onClick={retry}
            >
              Try again
            </Button>
          ) : null}
          {canContinue ? (
            <Button
              variant="secondary"
              disabled={retrying || activeRun?.continuing}
              onClick={() => void loadMore()}
            >
              {activeRun?.continuing
                ? review === undefined
                  ? 'Loading devices…'
                  : 'Checking devices…'
                : reviewPending
                  ? 'Check more devices'
                  : deviceRetry
                    ? retrySearch
                      ? 'Retry device search'
                      : 'Try again'
                    : 'Load more devices'}
            </Button>
          ) : null}
          {empty || (trimmedQuery === '' && results.length === 0) ? (
            <p className="global-search__empty">
              {empty
                ? 'No results match this search.'
                : 'Start typing to search, or open a recent result.'}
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
