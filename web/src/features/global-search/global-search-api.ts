import {
  createOwnerApiClient,
  type DeviceSummary,
  type FleetPackage,
  type MDMFleetEnrolment,
  type OwnerApiClient,
} from '../../admin-api'
import {
  searchSessionProofMatches,
  type ConsoleCapability,
} from '../../auth-client'
import type { CapabilityContextValue } from '../../auth/CapabilityContext'
import {
  consoleRoutes,
  consoleRouteVisible,
  type ConsoleRouteDefinition,
} from '../../app/route-manifest'
import {
  agentDeviceName,
  rowLogicalName,
  secondaryName,
  deviceManagementLabels,
  deviceListPlatformLabels,
  mergeAllDevices,
  reconcileDeviceListRows,
  type AllDevicesRow,
} from '../fleet/all-devices-model'
import { adePageLimit, mdmPageLimit } from '../fleet/all-devices-sources'
import {
  deviceReviewActions,
  type DeviceReviewAction,
  type DeviceReviewIntent,
} from '../device-record/device-action-intent'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { enrolmentLifecycleAvailability } from '../mdm-enrolments/enrolment-lifecycle'
import { createBrewfilesApi } from '../brewfiles/brewfiles-api'
import { createDirectoryUsersClient } from '../directory-users/directory-users-api'
import type { AppsCatalogueAPI } from '../mdm-apps-catalogue/apps-catalogue-api'
import { searchLibrary } from '../mdm-configuration/builder-client'
import { detailPath } from '../mdm-configuration/library-presentation'
import type { PackageCatalogueAPI } from '../mdm-package-catalogue/package-catalogue-api'
import type { ADEAPI, ADEDevice } from '../fleet/ade-api'
import {
  createDeviceGroupsAPI,
  type DeviceGroup,
  type DeviceGroupsAPI,
} from '../fleet/device-groups-api'
import {
  createOperationsApiClient,
  type OperationSummaryV1,
  type OperationsApiClient,
} from '../operations/operations-api'
import {
  createRuntimeSettingsApi,
  type RuntimeSettingsApi,
} from '../runtime-settings/runtime-settings-api'
import {
  domainLabel,
  editorEntries,
  matchingEntries,
  readableEntries,
  runtimeEntries,
  type SettingEntry,
} from '../settings-directory/settings-directory'

export type GlobalSearchResultKind =
  | 'device'
  | 'group'
  | 'package'
  | 'operation'
  | 'page'
  | 'setting'
  | 'configuration'
  | 'brewfile'
  | 'signed-package'
  | 'managed-app'
  | 'person'
  | 'enrolment'

type DeviceSearchStatus =
  | 'current'
  | 'stale'
  | 'never-seen'
  | 'active'
  | 'revoked'
  | 'enrolled'
  | 'retired'
  | 'awaiting-enrolment'

export const deviceSearchStatusLabels: Record<DeviceSearchStatus, string> = {
  current: 'Current',
  stale: 'Stale',
  'never-seen': 'Never seen',
  active: 'Active',
  revoked: 'Revoked',
  enrolled: 'Enrolled',
  retired: 'Retired',
  'awaiting-enrolment': 'Awaiting enrolment',
}

export type GlobalSearchResult = {
  readonly kind: GlobalSearchResultKind
  readonly id: string
  readonly label: string
  readonly description: string
  readonly href: string
  readonly recent?: boolean
  readonly logicalName?: string
  readonly exactIdentifier?: true
  readonly contextMatch?: boolean
  readonly deviceStatus?: DeviceSearchStatus
  readonly lastSeenAt?: string | null
  readonly review?: DeviceReviewIntent
}

export type RecentGlobalSearchResult = GlobalSearchResult & {
  readonly selectedAt: number
}

type GlobalSearchSources = {
  readonly devices: Pick<OwnerApiClient, 'listDevices'>
  /**
   * The MDM and automated-enrolment populations the agent list never holds.
   * Without them the device search covers agents only.
   */
  readonly mdm?: Pick<OwnerApiClient, 'getMDMEnrolments'>
  readonly actionReads?: Pick<
    OwnerApiClient,
    'getDeviceMDMIdentity' | 'getMDMEnrolment'
  >
  readonly ade?: Pick<ADEAPI, 'list'>
  readonly groups: Pick<DeviceGroupsAPI, 'list'>
  readonly packages: Pick<OwnerApiClient, 'getFleetPackages'>
  readonly operations: Pick<OperationsApiClient, 'listOperations'>
  readonly configurations?: (search: string) => ReturnType<typeof searchLibrary>
  readonly brewfiles?: Pick<ReturnType<typeof createBrewfilesApi>, 'search'>
  readonly signedPackages?: Pick<PackageCatalogueAPI, 'read'>
  /**
   * The managed iPhone and iPad apps, the only Apps catalogue records with a
   * title. The read takes no search, so the palette matches its rows.
   */
  readonly managedApps?: Pick<AppsCatalogueAPI, 'read'>
  readonly people?: Pick<
    ReturnType<typeof createDirectoryUsersClient>,
    'search'
  >
  /** The settings the server publishes; editors that are pages need no read. */
  readonly settings?: Pick<RuntimeSettingsApi, 'read'>
}

import { operatorHome, visibleTaskViews } from '../../app/operator-navigation'

type PageRoute = Pick<
  ConsoleRouteDefinition,
  | 'id'
  | 'path'
  | 'label'
  | 'section'
  | 'searchTerms'
  | 'capability'
  | 'requiredCapability'
  | 'alternateCapability'
  | 'deviceGroupScoped'
>

const resultLimitPerKind = 5
type DeviceSearchPage = {
  readonly results: readonly GlobalSearchResult[]
  readonly answered: boolean
  readonly incomplete: boolean
  readonly failed: boolean
  /** Action lookups have candidates left in a batch or a readable source. */
  readonly reviewPending?: boolean
  readonly loadMore?: () => Promise<DeviceSearchPage>
}

/**
 * The source boundary is deliberately subject-neutral: a future MDM consumer
 * can contribute another bounded result kind without changing search ranking.
 */
export function createBrowserGlobalSearch(sources: GlobalSearchSources) {
  return async function search(
    rawQuery: string,
    capabilities: readonly ConsoleCapability[],
    signal?: AbortSignal,
    deviceGroupScoped = false,
    review?: DeviceReviewAction,
  ): Promise<{
    results: readonly GlobalSearchResult[]
    unavailable: readonly GlobalSearchResultKind[]
    /** Kinds whose results may be missing rows: a bounded read stopped early or a channel failed. */
    incomplete?: readonly GlobalSearchResultKind[]
    deviceFailed?: boolean
    reviewPending?: boolean
    loadMoreDevices?: DeviceSearchPage['loadMore']
  }> {
    const query = rawQuery.trim()
    if (query === '') return { results: [], unavailable: [] }
    const granted = new Set<ConsoleCapability>(capabilities)
    if (review !== undefined) {
      if (
        !granted.has('fleet.read') ||
        !granted.has(deviceReviewActions[review].capability)
      )
        return { results: [], unavailable: [] }
      const page = await searchDevices(
        { ...sources, ade: undefined },
        query,
        signal,
        undefined,
        review,
      )
      return {
        results: page.results,
        unavailable: page.answered ? [] : ['device'],
        incomplete: page.incomplete ? ['device'] : [],
        deviceFailed: page.failed,
        reviewPending: page.reviewPending,
        loadMoreDevices: page.loadMore,
      }
    }
    const requests: Promise<readonly GlobalSearchResult[]>[] = []
    const kinds: GlobalSearchResultKind[] = []
    const incomplete = new Set<GlobalSearchResultKind>()
    let devices: DeviceSearchPage | undefined

    if (granted.has('fleet.read')) {
      kinds.push('device')
      // A device-group scoped session reaches only the two narrowed device
      // lists (agent devices and MDM enrolments), never fleet-wide ADE records.
      const deviceSources = deviceGroupScoped
        ? { ...sources, ade: undefined }
        : sources
      requests.push(
        searchDevices(deviceSources, query, signal).then((page) => {
          devices = page
          return page.results
        }),
      )
    }
    if (!deviceGroupScoped && granted.has('device-groups.read')) {
      kinds.push('group')
      requests.push(
        sources.groups.list({ search: query }).then((page) => {
          if (page.nextCursor != null) incomplete.add('group')
          return page.items.map(groupResult)
        }),
      )
    }
    if (!deviceGroupScoped && granted.has('fleet.read')) {
      kinds.push('package')
      requests.push(
        Promise.allSettled([
          sources.packages.getFleetPackages('formula', query),
          sources.packages.getFleetPackages('cask', query),
        ]).then((reads) => {
          const pages = reads.flatMap((read) =>
            read.status === 'fulfilled' ? [read.value] : [],
          )
          if (pages.length === 0) throw new Error('Package search unavailable')
          if (
            pages.length < reads.length ||
            pages.some((page) => page.truncated)
          )
            incomplete.add('package')
          return pages.flatMap((page) => page.items.map(packageResult))
        }),
      )
    }
    if (!deviceGroupScoped && granted.has('operations.read')) {
      kinds.push('operation')
      requests.push(
        sources.operations.listOperations({ search: query }).then((page) => {
          if (page.nextCursor != null) incomplete.add('operation')
          return page.items.map(operationResult)
        }),
      )
    }

    const {
      configurations,
      brewfiles,
      signedPackages,
      managedApps,
      people,
      settings,
    } = sources
    if (!deviceGroupScoped && configurations && granted.has('fleet.read')) {
      kinds.push('configuration')
      requests.push(
        configurations(query).then((page) => {
          if (page.truncated) incomplete.add('configuration')
          return page.items.map<GlobalSearchResult>((item) => ({
            kind: 'configuration',
            id: `${item.kind}:${item.id}`,
            label: item.name,
            description:
              item.kind === 'profile' ? 'Configuration profile' : 'Declaration',
            href: detailPath(item),
            ...identifierMatch(query, item.id),
          }))
        }),
      )
    }
    if (!deviceGroupScoped && brewfiles && granted.has('brewfiles.manage')) {
      kinds.push('brewfile')
      requests.push(
        brewfiles.search(query).then((page) => {
          if (page.truncated) incomplete.add('brewfile')
          return page.items.map<GlobalSearchResult>((item) => ({
            kind: 'brewfile',
            id: item.id,
            label: item.name,
            description: 'Brewfile',
            href: `/library/brewfiles?search=${encodeURIComponent(item.id)}`,
          }))
        }),
      )
    }
    if (!deviceGroupScoped && signedPackages && granted.has('fleet.read')) {
      kinds.push('signed-package')
      requests.push(
        signedPackages.read(query).then((catalogue) => {
          if (catalogue.truncated) incomplete.add('signed-package')
          return catalogue.items.map<GlobalSearchResult>((item) => ({
            kind: 'signed-package',
            id: item.id,
            label: item.displayName,
            description: 'Signed package',
            href: `/library/signed-packages?item=${encodeURIComponent(item.id)}`,
          }))
        }),
      )
    }
    if (!deviceGroupScoped && managedApps && granted.has('fleet.read')) {
      kinds.push('managed-app')
      requests.push(
        managedApps.read().then((catalogue) =>
          catalogue.iosApps
            .filter((app) =>
              matches(query, [
                app.displayName ?? '',
                app.identifier,
                app.bundleId ?? '',
                app.appStoreId ?? '',
              ]),
            )
            .map<GlobalSearchResult>((app) => ({
              kind: 'managed-app',
              id: app.id,
              label: app.displayName ?? app.identifier,
              description: 'Managed app',
              href: `/library/apps?app=${encodeURIComponent(app.id)}`,
              ...identifierMatch(
                query,
                app.identifier,
                app.bundleId,
                app.appStoreId,
              ),
            })),
        ),
      )
    }
    if (
      !deviceGroupScoped &&
      people &&
      granted.has('fleet.read') &&
      granted.has('fleet.metadata.read')
    ) {
      kinds.push('person')
      requests.push(
        people.search(query, undefined, signal).then((page) => {
          if (page.nextCursor != null) incomplete.add('person')
          return (
            page.items
              // The directory can look up an exact subject; the palette only
              // matches the person's displayed directory fields.
              .filter((item) =>
                matches(query, [item.displayName ?? '', item.userName ?? '']),
              )
              .map<GlobalSearchResult>((item) => ({
                kind: 'person',
                id: item.id,
                label: item.displayName ?? item.userName ?? 'Assigned user',
                description: 'Assigned user',
                href: `/devices/users/${encodeURIComponent(item.id)}`,
                ...identifierMatch(query, item.userName),
              }))
          )
        }),
      )
    }

    if (
      !deviceGroupScoped &&
      settings !== undefined &&
      granted.has('governance.read')
    ) {
      kinds.push('setting')
      requests.push(
        settings
          .read()
          .then((view) =>
            matchingEntries(query, runtimeEntries(view.settings)).map(
              settingResult,
            ),
          ),
      )
    }

    const settled = await Promise.allSettled(requests)
    const unavailable = kinds.filter(
      (kind, index) =>
        settled[index].status === 'rejected' ||
        (kind === 'device' && devices?.answered === false),
    )
    if (
      settled.length > 0 &&
      unavailable.length === settled.length &&
      devices?.loadMore === undefined
    )
      throw new Error('Search unavailable')
    if (devices?.incomplete) incomplete.add('device')
    return {
      results: settled.flatMap((item) =>
        item.status === 'fulfilled' ? item.value : [],
      ),
      unavailable,
      ...(incomplete.size > 0
        ? { incomplete: kinds.filter((kind) => incomplete.has(kind)) }
        : {}),
      ...(devices?.failed ? { deviceFailed: true } : {}),
      ...(devices?.loadMore ? { loadMoreDevices: devices.loadMore } : {}),
    }
  }
}

/**
 * Search the same populations as All devices. Reconcile accumulated results
 * after each page; one channel can fail without discarding another's results.
 */
async function searchDevices(
  sources: GlobalSearchSources,
  query: string,
  signal?: AbortSignal,
  previous?: DeviceSearchContinuation,
  review?: DeviceReviewAction,
): Promise<DeviceSearchPage> {
  // Drain the current candidates before advancing source cursors. Re-ranking
  // an accumulated source page cannot push an unchecked row behind old work.
  const deviceChannels = previous?.reviews?.pending
    ? previous.channels
    : await readDeviceChannels(sources, query, signal, previous?.channels)
  const { agents, enrolments, records } = deviceChannels
  const channels = [agents, enrolments, records]
  const answered = channels.some(
    (channel) => channel?.cursor !== undefined && !channel.unavailable,
  )
  const failed = channels.some((channel) => channel?.failed)
  const hasMore = channels.some(
    (channel) => channel !== undefined && channel.cursor !== null,
  )
  const incomplete = hasMore || channels.some((channel) => channel?.unavailable)
  const candidates = mergeAllDevices({
    agents: agents.items,
    mdm:
      enrolments?.items.filter(
        ({ state }) => state === 'active' || state === 'retired',
      ) ?? [],
    ade: records?.items ?? [],
    adeIdentity: 'enrolment-only',
    compliance: null,
    groups: null,
  })
  const retired = (row: AllDevicesRow) =>
    row.agent?.retiredAt != null || row.mdm?.state === 'retired'
  // A historical link must not replace a present-day enrolment or ADE row.
  const rows = [
    ...reconcileDeviceListRows(candidates.filter((row) => !retired(row))),
    ...reconcileDeviceListRows(candidates.filter(retired)),
  ]
  let continuation: Promise<DeviceSearchPage> | undefined
  const reviews =
    review && sources.actionReads
      ? await readActionTargets(
          sources.actionReads,
          rows,
          review,
          query,
          signal,
          previous?.reviews?.checks,
        )
      : undefined
  return {
    results:
      review === undefined
        ? rows.map((row) => deviceRowResult(row, query))
        : (reviews?.results ?? []),
    answered,
    incomplete:
      incomplete || reviews?.pending === true || reviews?.failed === true,
    failed: failed || reviews?.failed === true,
    ...(review === undefined
      ? {}
      : {
          reviewPending:
            reviews?.pending === true ||
            channels.some(
              (channel) =>
                channel !== undefined &&
                !channel.failed &&
                channel.cursor !== null,
            ),
        }),
    ...((hasMore || reviews?.pending || reviews?.failed) && !signal?.aborted
      ? {
          // Coalesce repeated activation of the same page. Ordinary source
          // failures return a new page with the failed cursor still retryable.
          loadMore: () =>
            (continuation ??= searchDevices(
              sources,
              query,
              signal,
              { channels: deviceChannels, reviews },
              review,
            ).catch((error: unknown) => {
              continuation = undefined
              throw error
            })),
        }
      : {}),
  }
}

async function readDeviceChannels(
  sources: GlobalSearchSources,
  query: string,
  signal?: AbortSignal,
  previous?: DeviceSearchChannels,
): Promise<DeviceSearchChannels> {
  const { mdm, ade } = sources
  const [agents, enrolments, records] = await Promise.all([
    readDevicePages(
      (cursor) =>
        sources.devices.listDevices({
          search: query,
          ...(cursor === undefined ? {} : { cursor }),
        }),
      previous?.agents,
      1,
      (row) => row.id,
      signal,
    ),
    mdm &&
      readDevicePages(
        async (cursor) => {
          const page = await mdm.getMDMEnrolments({
            cursor,
            state: 'all',
            search: query,
          })
          return { items: page.enrolments, nextCursor: page.nextCursor }
        },
        previous?.enrolments,
        previous === undefined ? mdmPageLimit : 1,
        (row) => row.enrolmentId,
        signal,
        true, // Preserve the shared merge's first row for each enrolment ID.
      ),
    ade &&
      readDevicePages(
        async (cursor) => {
          const page = await ade.list(cursor, query)
          return page.status === 'no-token'
            ? { sourceUnavailable: true }
            : { items: page.devices, nextCursor: page.nextCursor }
        },
        previous?.records,
        previous === undefined ? adePageLimit : 1,
        (row) => row.id,
        signal,
      ),
  ])
  return { agents, enrolments, records }
}

type ActionTargetChecks = ReadonlyMap<
  string,
  GlobalSearchResult | null | 'failed'
>
type DeviceSearchContinuation = {
  readonly channels: DeviceSearchChannels
  readonly reviews?: {
    readonly checks: ActionTargetChecks
    readonly pending: boolean
  }
}

// The bounded live reads prevent a broad action query from fanning out over
// the fleet. Known unsupported targets never reach the confirmation list.
async function readActionTargets(
  api: NonNullable<GlobalSearchSources['actionReads']>,
  rows: readonly AllDevicesRow[],
  action: DeviceReviewAction,
  query: string,
  signal?: AbortSignal,
  previous?: ActionTargetChecks,
) {
  const candidates = rows.flatMap((row) => {
    if (row.agent !== null) {
      if (
        row.agent.platform !== 'macos' ||
        row.agent.retiredAt != null ||
        row.agent.authorityStatus !== 'active'
      )
        return []
    } else if (
      row.mdm?.state !== 'active' ||
      row.mdm.enrolmentType !== 'device'
    ) {
      return []
    }
    if (
      row.platformValue === 'linux' ||
      !matches(query, [
        row.name,
        rowLogicalName(row) ?? '',
        row.agent?.facts?.serialNumber ?? '',
        row.agent?.id ?? '',
        row.mdm?.serialNumber ?? '',
        row.mdm?.enrolmentId ?? '',
      ])
    )
      return []
    return [{ row, result: deviceRowResult(row, query) }]
  })
  const exact = rankGlobalSearchResults(
    candidates.map(({ result }) => result),
    [],
    query,
  )
  const rowsByHref = new Map(
    candidates.map(({ row, result }) => [result.href, row]),
  )
  const checks = new Map(previous)
  const unchecked = exact.filter(({ href }) => !checks.has(href))
  const byHref = new Map(exact.map((result) => [result.href, result]))
  const retries = [...checks].flatMap(([href, result]) => {
    const candidate = byHref.get(href)
    return result === 'failed' && candidate ? [candidate] : []
  })
  const limit = 12
  const batch = (unchecked.length > 0 ? unchecked : retries).slice(0, limit)
  signal?.throwIfAborted()
  const reads = await Promise.allSettled(
    batch.map(async (result) => {
      const row = rowsByHref.get(result.href)!
      const forward =
        row.agent && (await api.getDeviceMDMIdentity(row.agent.id))
      const enrolmentId = forward ? forward.enrolmentId : row.mdm?.enrolmentId
      signal?.throwIfAborted()
      if (!enrolmentId) return null
      const detail = await api.getMDMEnrolment(enrolmentId, {
        view: 'eligibility',
        signal,
      })
      signal?.throwIfAborted()
      if (
        detail.enrolment.enrolmentId !== enrolmentId ||
        detail.enrolment.enrolmentType !== 'device' ||
        detail.enrolment.state !== 'active'
      )
        return null
      // An agent match is only actionable with independent proof from
      // that enrolment. Do not fall back to a native action on a stale link.
      const agentId = detail.verifiedAgentDeviceId
      if (row.agent && row.agent.id !== agentId) return null
      if (agentId) {
        const identity = forward ?? (await api.getDeviceMDMIdentity(agentId))
        if (
          identity.deviceId !== agentId ||
          identity.enrolmentId !== enrolmentId
        )
          return null
      }
      const available =
        action === 'retire'
          ? enrolmentLifecycleAvailability('retire', detail.enrolment.state)
              .available
          : detail.actions.some(
              (item) => item.action === action && item.available,
            )
      if (!available) return null
      return {
        ...result,
        kind: 'enrolment',
        id: enrolmentId,
        label: `${deviceReviewActions[action].label} ${result.label}`,
        description: 'Review MDM enrolment action',
        href: agentId
          ? deviceRecordHref('agent', agentId, 'overview')
          : deviceRecordHref('enrolment', enrolmentId, 'overview'),
        review: { action, enrolmentId },
      } satisfies GlobalSearchResult
    }),
  )
  signal?.throwIfAborted()
  for (const [index, item] of reads.entries()) {
    const { href } = batch[index]!
    // Put a failed retry at the back so a permanent failure cannot starve
    // later candidates which also need a retry.
    checks.delete(href)
    checks.set(href, item.status === 'fulfilled' ? item.value : 'failed')
  }
  const results = new Map<string, GlobalSearchResult>()
  for (const { href } of exact) {
    const result = checks.get(href)
    if (result && result !== 'failed' && !results.has(result.id))
      results.set(result.id, result)
  }
  return {
    results: [...results.values()],
    checks,
    pending: unchecked.length > limit,
    failed: exact.some(({ href }) => checks.get(href) === 'failed'),
  }
}

type DeviceChannel<T> = {
  readonly items: readonly T[]
  /** Undefined is the first page; null is exhaustion. */
  readonly cursor: string | null | undefined
  readonly failed: boolean
  readonly unavailable?: true
}

type DeviceSearchChannels = {
  readonly agents: DeviceChannel<DeviceSummary>
  readonly enrolments: DeviceChannel<MDMFleetEnrolment> | undefined
  readonly records: DeviceChannel<ADEDevice> | undefined
}

async function readDevicePages<T>(
  read: (cursor?: string) => Promise<
    | {
        readonly items: readonly T[]
        readonly nextCursor: string | null
      }
    | { readonly sourceUnavailable: true }
  >,
  previous: DeviceChannel<T> | undefined,
  pageLimit: number,
  id: (item: T) => string,
  signal?: AbortSignal,
  keepFirst = false,
): Promise<DeviceChannel<T>> {
  if (previous?.cursor === null) return previous
  const items = new Map(previous?.items.map((item) => [id(item), item]))
  let cursor: DeviceChannel<T>['cursor'] = previous?.cursor
  for (let page = 0; page < pageLimit && !signal?.aborted; page++) {
    try {
      const next = await read(cursor ?? undefined)
      // No ADE token means the source is unavailable, not an empty last page.
      if ('sourceUnavailable' in next)
        return { items: [], cursor: null, failed: false, unavailable: true }
      for (const item of next.items) {
        const key = id(item)
        if (!keepFirst || !items.has(key)) items.set(key, item)
      }
      cursor = next.nextCursor ?? null
      if (cursor === null) break
    } catch {
      // Preserve both earlier rows and the exact cursor that failed.
      return { items: [...items.values()], cursor, failed: true }
    }
  }
  return { items: [...items.values()], cursor, failed: false }
}

function matches(query: string, values: readonly string[]): boolean {
  const needle = query.toLocaleLowerCase()
  return values.some((value) => value.toLocaleLowerCase().includes(needle))
}

function deviceRowResult(
  row: AllDevicesRow,
  query: string,
): GlobalSearchResult {
  if (row.agent !== null) return deviceResult(row.agent, query)
  const logicalName = rowLogicalName(row)
  const platform =
    row.platformValue === null
      ? 'Unknown platform'
      : deviceListPlatformLabels[row.platformValue]
  return {
    kind: row.mdm === null ? 'device' : 'enrolment',
    id: row.key,
    label: row.name,
    description: [
      logicalName,
      deviceManagementLabels[row.managementValue],
      platform,
    ]
      .filter(Boolean)
      .join(' · '),
    href: row.href,
    deviceStatus:
      row.mdm === null
        ? 'awaiting-enrolment'
        : row.mdm.state === 'retired'
          ? 'retired'
          : 'enrolled',
    lastSeenAt: row.lastSeenValue,
    ...identifierMatch(
      query,
      row.mdm?.enrolmentId,
      row.mdm?.serialNumber,
      row.ade?.id,
      row.ade?.serial,
    ),
    ...(logicalName === undefined ? {} : { logicalName }),
  }
}

export function createDefaultBrowserGlobalSearch() {
  return async function searchForSession(
    query: string,
    capabilities: readonly ConsoleCapability[],
    signal: AbortSignal,
    sessionIdentity: object,
    onRefusal: () => void,
    deviceGroupScoped = false,
    review?: DeviceReviewAction,
  ): ReturnType<ReturnType<typeof createBrowserGlobalSearch>> {
    const check = (headers?: Headers) => {
      signal.throwIfAborted()
      if (!searchSessionProofMatches(sessionIdentity, headers)) {
        onRefusal()
        throw new Error('Search session is no longer current')
      }
    }
    // Every search source already supplies a CSRF header and verifies it on
    // the server. Do not rewrite it: require the one that read this view.
    const request: typeof fetch = async (input, init) => {
      check(new Headers(init?.headers))
      const response = await fetch(input, {
        ...init,
        signal,
        cache: 'no-store',
      })
      if (response.status === 401 || response.status === 403) onRefusal()
      else check()
      return response
    }
    const owner = createOwnerApiClient({ fetch: request })
    const search = createBrowserGlobalSearch({
      devices: owner,
      mdm: owner,
      actionReads: owner,
      ade: owner.ade,
      groups: createDeviceGroupsAPI({ fetch: request }),
      packages: owner,
      operations: createOperationsApiClient({ fetch: request }),
      configurations: (search) => searchLibrary(search, signal, request),
      brewfiles: createBrewfilesApi({ fetch: request }),
      signedPackages: owner.packageCatalogue,
      managedApps: owner.appsCatalogue,
      people: createDirectoryUsersClient({ fetch: request }),
      settings: createRuntimeSettingsApi({ fetch: request }),
    })
    // Also check at publication, after the clients have read their bodies.
    const bindPage = (
      loadMore: DeviceSearchPage['loadMore'],
    ): DeviceSearchPage['loadMore'] =>
      loadMore === undefined
        ? undefined
        : async () => {
            check()
            const page = await loadMore()
            check()
            return { ...page, loadMore: bindPage(page.loadMore) }
          }

    check()
    const reply = await search(
      query,
      capabilities,
      signal,
      deviceGroupScoped,
      review,
    )
    check()
    return { ...reply, loadMoreDevices: bindPage(reply.loadMoreDevices) }
  }
}

export function pageSearchResults(
  rawQuery: string,
  routes: readonly PageRoute[],
  hasCapability: CapabilityContextValue['hasCapability'],
  deviceGroupScoped = false,
): readonly GlobalSearchResult[] {
  const query = rawQuery.trim()
  if (query === '') return []
  const results: GlobalSearchResult[] = []
  for (const route of routes) {
    if (
      route.path.includes(':') ||
      !consoleRouteVisible(route, hasCapability, deviceGroupScoped)
    )
      continue
    const home = operatorHome(route)
    const primary = home?.task.pages[0] === route.id
    const context = `${route.label} ${route.section} ${home?.section ?? ''} ${primary ? home?.task.title : ''}`
    const contextMatch = matchesPageWords(query, context)
    if (
      !contextMatch &&
      !matchesPageWords(query, `${context} ${route.searchTerms ?? ''}`)
    )
      continue
    results.push({
      kind: 'page',
      id: route.id,
      label: route.label,
      description: home
        ? home.section +
          (home.task.title !== route.label ? ' · ' + home.task.title : ' page')
        : route.section + ' page',
      href: route.path,
      ...(contextMatch ? { contextMatch } : {}),
    })
  }
  for (const view of visibleTaskViews(hasCapability, deviceGroupScoped)) {
    if (
      routes.some((route) => route.id === view.target) &&
      matchesPageWords(query, view.label)
    )
      results.push({
        kind: 'page',
        id: view.id,
        label: view.label,
        description: view.section + ' view',
        href: view.path,
      })
  }
  return results
}

/**
 * The editors that are pages of their own, found by the task they are for. One
 * whose page the query already found is listed once, as that page.
 */
export function settingSearchResults(
  rawQuery: string,
  hasCapability: CapabilityContextValue['hasCapability'],
  pages: readonly GlobalSearchResult[] = [],
  deviceGroupScoped = false,
): readonly GlobalSearchResult[] {
  if (deviceGroupScoped) return []
  return matchingEntries(
    rawQuery,
    readableEntries(editorEntries, hasCapability),
  )
    .filter(({ href }) => !pages.some((page) => page.href === href))
    .map(settingResult)
}

function searchWords(text: string): readonly string[] {
  return (
    text
      .toLocaleLowerCase()
      .replace(/\benrollment(s)?\b/gu, 'enrolment$1')
      .match(/[\p{L}\p{N}]+/gu) ?? []
  )
}

function matchesPageWords(query: string, text: string): boolean {
  const wanted = searchWords(query)
  const available = searchWords(text)
  return (
    matches(query, [text]) ||
    (wanted.length > 0 &&
      wanted.every((word) =>
        available.some((candidate) => candidate.startsWith(word)),
      ))
  )
}

function identifierMatch(
  query: string,
  ...values: readonly (string | null | undefined)[]
): Pick<GlobalSearchResult, 'exactIdentifier'> {
  const needle = query.toLocaleLowerCase()
  return values.some((value) => value?.toLocaleLowerCase() === needle)
    ? { exactIdentifier: true }
    : {}
}

function relevance(query: string, result: GlobalSearchResult): number {
  if (query === '') return 0
  const exact = (value: string) => value.toLocaleLowerCase() === query
  if (result.exactIdentifier || (result.kind !== 'page' && exact(result.id)))
    return 4
  if (exact(result.label)) return 3
  if (matchesPageWords(query, result.label) || result.contextMatch) return 2
  if (matches(query, [result.logicalName ?? '', result.description])) return 1
  return 0
}

/** Apply the palette's per-kind display limit after eligibility and ranking. */
export function limitGlobalSearchResults(
  results: readonly GlobalSearchResult[],
): readonly GlobalSearchResult[] {
  const counts = new Map<GlobalSearchResultKind, number>()
  return results.filter(({ kind }) => {
    // Device pages replace and reconcile the accumulated inventory rows.
    if (kind === 'device' || kind === 'enrolment') return true
    const count = counts.get(kind) ?? 0
    counts.set(kind, count + 1)
    return count < resultLimitPerKind
  })
}

export function rankGlobalSearchResults(
  results: readonly GlobalSearchResult[],
  recent: readonly RecentGlobalSearchResult[],
  rawQuery = '',
): readonly GlobalSearchResult[] {
  const query = rawQuery.trim().toLocaleLowerCase()
  const selectedAt = new Map(recent.map((item) => [item.href, item.selectedAt]))
  return results
    .map((result) => ({
      result,
      relevance: relevance(query, result),
      recent: selectedAt.get(result.href) ?? -1,
    }))
    .sort(
      (left, right) =>
        Number(left.result.deviceStatus === 'retired') -
          Number(right.result.deviceStatus === 'retired') ||
        right.relevance - left.relevance ||
        right.recent - left.recent ||
        left.result.label.localeCompare(right.result.label) ||
        (left.result.logicalName ?? '').localeCompare(
          right.result.logicalName ?? '',
          undefined,
          { sensitivity: 'base' },
        ) ||
        left.result.kind.localeCompare(right.result.kind) ||
        left.result.id.localeCompare(right.result.id) ||
        left.result.href.localeCompare(right.result.href),
    )
    .map(({ result, recent }) =>
      recent < 0 ? result : { ...result, recent: true },
    )
}

export function visibleRecentResults<T extends GlobalSearchResult>(
  recent: readonly T[],
  hasCapability: CapabilityContextValue['hasCapability'],
  deviceGroupScoped = false,
): readonly T[] {
  return recent.filter((item) => {
    if (item.kind === 'page') {
      if (
        visibleTaskViews(hasCapability, deviceGroupScoped).some(
          (view) => view.id === item.id && view.path === item.href,
        )
      )
        return true
      const route = consoleRoutes.find(
        (entry: PageRoute) => entry.id === item.id && entry.path === item.href,
      )
      return (
        route !== undefined &&
        consoleRouteVisible(route, hasCapability, deviceGroupScoped)
      )
    }
    if (item.kind === 'device' || item.kind === 'enrolment')
      return hasCapability('fleet.read')
    if (deviceGroupScoped) return false
    if (item.kind === 'setting') {
      if (item.id.startsWith('runtime:'))
        return hasCapability('governance.read', 'fleet')
      const entry = editorEntries.find(
        ({ id, href }) => id === item.id && href === item.href,
      )
      return (
        entry !== undefined &&
        readableEntries([entry], hasCapability).length > 0
      )
    }
    if (
      item.kind === 'package' ||
      item.kind === 'configuration' ||
      item.kind === 'signed-package' ||
      item.kind === 'managed-app'
    )
      return hasCapability('fleet.read', 'fleet')
    if (item.kind === 'person')
      return (
        hasCapability('fleet.read', 'fleet') &&
        hasCapability('fleet.metadata.read', 'fleet')
      )
    if (item.kind === 'brewfile')
      return hasCapability('brewfiles.manage', 'fleet')
    if (item.kind === 'group')
      return hasCapability('device-groups.read', 'fleet')
    if (item.kind === 'operation')
      return hasCapability('operations.read', 'fleet')
    return false
  })
}

export function readRecentGlobalSearchResults(
  storage: Pick<Storage, 'getItem'> | null,
  operator: string | null,
  now = Date.now(),
): readonly RecentGlobalSearchResult[] {
  if (storage === null || !operator) return []
  try {
    const value: unknown = JSON.parse(
      storage.getItem(`brewmdm.global-search.recent.v2:${operator}`) ?? '[]',
    )
    if (!Array.isArray(value)) return []
    return value
      .filter(
        (item): item is RecentGlobalSearchResult =>
          isRecentResult(item) &&
          item.selectedAt <= now &&
          now - item.selectedAt <= 86_400_000,
      )
      .slice(0, 8)
  } catch {
    return []
  }
}

export function storeRecentGlobalSearchResult(
  storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null,
  operator: string | null,
  result: GlobalSearchResult,
  selectedAt = Date.now(),
) {
  if (storage === null || !operator) return
  // Search added these object names from live, capability-checked reads. Do
  // not let retained names outlive the source scope in browser storage.
  if (
    result.kind === 'person' ||
    result.kind === 'configuration' ||
    result.kind === 'brewfile' ||
    result.kind === 'signed-package' ||
    result.kind === 'managed-app' ||
    result.kind === 'enrolment'
  )
    return
  const current = readRecentGlobalSearchResults(storage, operator, selectedAt)
  const { kind, id, label, description, href } = result
  const next = [
    { kind, id, label, description, href, recent: true, selectedAt },
    ...current.filter((item) => item.href !== result.href),
  ].slice(0, 8)
  try {
    storage.removeItem('brewmdm.global-search.recent')
    storage.setItem(
      `brewmdm.global-search.recent.v2:${operator}`,
      JSON.stringify(next),
    )
  } catch {
    // Search remains available when browser storage is restricted or full.
  }
}

function deviceResult(
  device: DeviceSummary,
  query: string,
): GlobalSearchResult {
  const serial = device.facts?.serialNumber
  const label = agentDeviceName(device)
  const logicalName = secondaryName(label, device)
  return {
    kind: 'device',
    id: device.id,
    label,
    description: [logicalName, serial, device.id].filter(Boolean).join(' · '),
    href: `/devices/${encodeURIComponent(device.id)}`,
    deviceStatus:
      device.retiredAt != null
        ? 'retired'
        : (device.liveness ?? device.authorityStatus),
    lastSeenAt: device.liveness === 'never-seen' ? null : device.lastSeenAt,
    ...identifierMatch(query, serial),
    ...(logicalName === undefined ? {} : { logicalName }),
  }
}

function groupResult(group: DeviceGroup): GlobalSearchResult {
  return {
    kind: 'group',
    id: group.id,
    label: group.name,
    description: `Device group · ${group.id}`,
    href: `/devices/groups/${encodeURIComponent(group.id)}`,
  }
}

function packageResult(item: FleetPackage): GlobalSearchResult {
  return {
    kind: 'package',
    id: `${item.kind}:${item.identity}`,
    label: item.identity,
    description: `${item.kind} · ${item.devicesInstalled} devices`,
    href: `/software/packages/${encodeURIComponent(item.kind)}~${encodeURIComponent(item.identity)}`,
  }
}

function settingResult(entry: SettingEntry): GlobalSearchResult {
  return {
    kind: 'setting',
    id: entry.id,
    label: entry.label,
    description: `${domainLabel(entry.domain)} · ${entry.scope}`,
    href: entry.href,
  }
}

function operationResult(item: OperationSummaryV1): GlobalSearchResult {
  return {
    kind: 'operation',
    id: item.operationId,
    label: item.operationId,
    description: `${item.operation.kind} · ${item.operation.target.identity} · ${item.state}`,
    href: `/activity/operations/${encodeURIComponent(item.operationId)}`,
  }
}

function isRecentResult(value: unknown): value is RecentGlobalSearchResult {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return false
  const record = value as Record<string, unknown>
  const keys = Object.keys(record).sort()
  const expected = [
    'description',
    'href',
    'id',
    'kind',
    'label',
    'recent',
    'selectedAt',
  ]
  return (
    keys.length === expected.length &&
    keys.every((key, index) => key === expected[index]) &&
    (record.kind === 'device' ||
      record.kind === 'group' ||
      record.kind === 'package' ||
      record.kind === 'operation' ||
      record.kind === 'page' ||
      record.kind === 'setting') &&
    typeof record.id === 'string' &&
    record.id !== '' &&
    typeof record.label === 'string' &&
    record.label !== '' &&
    typeof record.description === 'string' &&
    typeof record.href === 'string' &&
    record.href.startsWith('/') &&
    record.recent === true &&
    typeof record.selectedAt === 'number' &&
    Number.isSafeInteger(record.selectedAt) &&
    record.selectedAt >= 0
  )
}
