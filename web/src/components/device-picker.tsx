import {
  useCallback,
  useEffect,
  useEffectEvent,
  useMemo,
  useRef,
  useState,
} from 'react'
import type { DeviceSummary, OwnerApiClient } from '../admin-api'
import { useReadById } from '../lib/use-read-by-id'
import { Button } from './button'
import {
  EntityPicker,
  type EntityPickerOption,
  type EntityPickerProps,
} from './entity-picker'

export type DeviceOption = Extract<EntityPickerOption, { kind: 'device' }>

export interface DeviceOptionPage {
  readonly options: readonly DeviceOption[]
  /** Reads the next page, or null when this page is the last one. */
  readonly more: (() => Promise<DeviceOptionPage>) | null
  /** One of several lists failed. `more` reads it again. */
  readonly incomplete?: boolean
  /** How many matches this page does not offer, by reason. */
  readonly leftOut?: Readonly<Record<string, number>>
}

export interface DeviceOptionSource {
  read(search: string): Promise<DeviceOptionPage>
  /** Names one chosen device that no page has shown. */
  readOne(identifier: string): Promise<DeviceOption>
}

type AgentDeviceClient = Pick<OwnerApiClient, 'listDevices' | 'getDevice'>

export function deviceOption(device: DeviceSummary): DeviceOption {
  return {
    kind: 'device',
    identifier: device.id,
    name: device.name,
    serialNumber: device.facts?.serialNumber ?? null,
    status: `${device.authorityStatus} · ${device.liveness ?? 'Liveness unavailable'}`,
    ...(device.placement === null ? {} : { context: device.placement }),
  }
}

/** Devices with the agent. The server searches and filters them. */
export function agentDeviceSource(
  owner: AgentDeviceClient,
  filters: {
    readonly status?: 'active'
    readonly platform?: 'macos' | 'linux'
  } = {},
): DeviceOptionSource {
  const read = async (
    search: string,
    cursor?: string,
  ): Promise<DeviceOptionPage> => {
    const page = await owner.listDevices({
      search,
      filters,
      ...(cursor === undefined ? {} : { cursor }),
    })
    const next = page.nextCursor
    if (next !== null && next === cursor)
      throw new Error('The device list repeated a page cursor.')
    return {
      options: page.items.map(deviceOption),
      more: next === null ? null : () => read(search, next),
    }
  }
  return {
    read: (search) => read(search),
    readOne: async (identifier) =>
      deviceOption(await owner.getDevice(identifier)),
  }
}

/** Device names by ID, for a page that shows results of devices it did not list. */
export function useDeviceNames(
  owner: Pick<OwnerApiClient, 'getDevice'>,
  identifiers: readonly string[],
): ReadonlyMap<string, string> {
  const read = useCallback(
    async (identifier: string) => (await owner.getDevice(identifier)).name,
    [owner],
  )
  return useReadById(identifiers, read)
}

interface DeviceList {
  readonly source: DeviceOptionSource | null
  readonly search: string | null
  readonly status: 'loading' | 'ready' | 'failed'
  readonly options: readonly DeviceOption[]
  readonly more: DeviceOptionPage['more']
  readonly incomplete: boolean
  readonly leftOut: Readonly<Record<string, number>>
}

const nothingRead: DeviceList = {
  source: null,
  search: null,
  status: 'loading',
  options: [],
  more: null,
  incomplete: false,
  leftOut: {},
}

function byIdentifier(
  ...lists: readonly (readonly DeviceOption[])[]
): readonly DeviceOption[] {
  return [
    ...new Map(
      lists.flat().map((option) => [option.identifier, option]),
    ).values(),
  ]
}

function addPage(list: DeviceList, page: DeviceOptionPage): DeviceList {
  const leftOut = { ...list.leftOut }
  for (const [reason, count] of Object.entries(page.leftOut ?? {}))
    leftOut[reason] = (leftOut[reason] ?? 0) + count
  return {
    source: list.source,
    search: list.search,
    status: 'ready',
    options: byIdentifier(list.options, page.options),
    more: page.more,
    incomplete: page.incomplete ?? false,
    leftOut,
  }
}

function devicesText(count: number): string {
  return `${count} device${count === 1 ? '' : 's'}`
}

/** Every device the source offers, without a search. Fails if any is missing. */
async function readEveryDevice(
  source: DeviceOptionSource,
  wanted: () => boolean,
): Promise<readonly DeviceOption[]> {
  const options: DeviceOption[] = []
  let read: DeviceOptionPage['more'] = () => source.read('')
  while (read !== null && wanted()) {
    const page: DeviceOptionPage = await read()
    if (page.incomplete)
      throw new Error('One of the device lists could not be read.')
    options.push(...page.options)
    read = page.more
  }
  return byIdentifier(options)
}

/**
 * Chooses devices from a fleet of any size. The server does the search and the
 * picker reads one page at a time. It says when more devices match than it
 * shows, and chosen devices stay listed whatever the search finds.
 */
export function DevicePicker({
  source,
  selectedIdentifiers,
  selectedOptions,
  emptyMessage = 'No devices are available.',
  onChange,
  selectAll = false,
  onSelectingAll,
  ...props
}: Omit<EntityPickerProps, 'entityKind' | 'options' | 'serverSearch'> & {
  /** Keep the same object between renders: a new one starts a new read. */
  readonly source: DeviceOptionSource
  /**
   * Offers to select every device of the source, whatever the search shows.
   * That reads every page, and adds nothing when one of them fails.
   */
  readonly selectAll?: boolean | undefined
  /**
   * True while every device is still being read: the selection is not yet what
   * was asked for, so a caller holds its submission.
   */
  readonly onSelectingAll?: ((selecting: boolean) => void) | undefined
}) {
  const [query, setQuery] = useState('')
  const [search, setSearch] = useState('')
  const [list, setList] = useState<DeviceList>(nothingRead)
  const [seen, setSeen] = useState<readonly DeviceOption[]>([])
  const request = useRef(0)

  useEffect(() => {
    const next = query.trim()
    if (next === search) return
    const timer = window.setTimeout(() => setSearch(next), 250)
    return () => window.clearTimeout(timer)
  }, [query, search])

  // Puts one read into the list it started from. A read that is no longer the
  // newest changes nothing.
  const load = useCallback(
    (start: DeviceList, read: () => Promise<DeviceOptionPage>) => {
      const generation = ++request.current
      void read().then(
        (page) => {
          if (generation !== request.current) return
          setList(addPage(start, page))
          setSeen((current) => byIdentifier(current, page.options))
        },
        () => {
          // Keep what this search already read, never the rows of another one.
          if (generation === request.current)
            setList({ ...start, status: 'failed', more: read })
        },
      )
    },
    [],
  )
  useEffect(() => {
    load({ ...nothingRead, source, search }, () => source.read(search))
    return () => {
      request.current += 1
    }
  }, [load, search, source])

  const [all, setAll] = useState<'idle' | 'reading' | 'failed'>('idle')
  const selectingAll = all === 'reading'
  const change = (identifiers: readonly string[]) => {
    if (all === 'failed') setAll('idle')
    onChange(identifiers)
  }
  const chooseEvery = useEffectEvent((options: readonly DeviceOption[]) =>
    onChange([
      ...new Set([
        ...selectedIdentifiers,
        ...options.map((option) => option.identifier),
      ]),
    ]),
  )
  useEffect(() => {
    if (!selectingAll) return
    let live = true
    void readEveryDevice(source, () => live).then(
      (options) => {
        if (!live) return
        setSeen((current) => byIdentifier(current, options))
        chooseEvery(options)
        setAll('idle')
      },
      () => {
        if (live) setAll('failed')
      },
    )
    return () => {
      live = false
    }
  }, [selectingAll, source])
  const publishSelectingAll = useEffectEvent((selecting: boolean) =>
    onSelectingAll?.(selecting),
  )
  useEffect(() => {
    publishSelectingAll(selectingAll)
    return () => publishSelectingAll(false)
  }, [selectingAll])

  const known = useMemo(
    () =>
      new Set([...seen, ...(selectedOptions ?? [])].map((o) => o.identifier)),
    [seen, selectedOptions],
  )
  const named = useReadById(
    list.search === null
      ? []
      : selectedIdentifiers.filter((identifier) => !known.has(identifier)),
    source.readOne,
  )
  const chosenOptions = useMemo(
    () => [...named.values(), ...(selectedOptions ?? []), ...seen],
    [named, seen, selectedOptions],
  )

  const searching =
    list.status === 'loading' ||
    list.source !== source ||
    list.search !== search ||
    query.trim() !== search
  const count = list.options.length
  const more = list.more !== null
  const status = searching
    ? query.trim() === ''
      ? 'Loading devices…'
      : 'Searching devices…'
    : list.status === 'failed'
      ? `Devices could not be loaded. ${count === 0 ? '' : `Only the first ${count} are shown. `}Existing selections are unchanged.`
      : list.incomplete
        ? `${devicesText(count)} shown. Some devices could not be listed.`
        : more
          ? `${devicesText(count)} shown. There are more: search by name, serial number or ID, or load more.`
          : `${devicesText(count)} found.`
  const leftOut = Object.entries(list.leftOut).filter(([, total]) => total > 0)
  const complete = !searching && list.status === 'ready' && !more
  return (
    <div
      onKeyDown={(event) => {
        // Enter in the search box must not submit the form around the picker.
        if (
          event.key === 'Enter' &&
          event.target instanceof HTMLInputElement &&
          event.target.type === 'search'
        )
          event.preventDefault()
      }}
    >
      <EntityPicker
        {...props}
        entityKind="device"
        options={list.options}
        selectedIdentifiers={selectedIdentifiers}
        onChange={change}
        selectedOptions={chosenOptions}
        serverSearch={{ query, onQueryChange: setQuery, status }}
        emptyMessage={
          !complete
            ? undefined
            : search === ''
              ? emptyMessage
              : 'No devices match this search.'
        }
      />
      {searching || leftOut.length === 0 ? null : (
        <p>
          Not listed:{' '}
          {leftOut.map(([reason, total]) => `${total} ${reason}`).join(', ')}.
        </p>
      )}
      {selectAll ? (
        <>
          {all === 'failed' ? (
            <p role="status">
              Not every device was selected. The earlier selection is unchanged.
            </p>
          ) : null}
          <Button
            type="button"
            variant="secondary"
            disabled={props.disabled || selectingAll}
            onClick={() => setAll('reading')}
          >
            {selectingAll
              ? 'Loading every device…'
              : query.trim() === ''
                ? 'Select all devices'
                : 'Select all devices, not only the matches'}
          </Button>
          <Button
            type="button"
            variant="secondary"
            disabled={
              props.disabled || selectingAll || selectedIdentifiers.length === 0
            }
            onClick={() => change([])}
          >
            Clear selection
          </Button>
        </>
      ) : null}
      {more ? (
        <Button
          type="button"
          variant="secondary"
          disabled={props.disabled || searching}
          onClick={() => {
            if (list.more === null) return
            setList({ ...list, status: 'loading' })
            load(list, list.more)
          }}
        >
          {list.status === 'failed' || list.incomplete
            ? 'Retry loading devices'
            : 'Load more devices'}
        </Button>
      ) : null}
    </div>
  )
}
