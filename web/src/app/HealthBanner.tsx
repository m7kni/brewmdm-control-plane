import { scheduleConsolePoll } from '../lib/use-console-poll'
import {
  createContext,
  useContext,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import {
  Sheet,
  SheetTrigger,
  SheetContent,
  SheetTitle,
  StatusWord,
} from '@m7kni/ui'
import { Link, parsePath, useLocation } from 'react-router'
import {
  createOwnerApiClient,
  OwnerApiError,
  type MaintenanceHealthDomain,
} from '../admin-api'
import {
  useCapabilities,
  type CapabilityContextValue,
} from '../auth/CapabilityContext'
import { Icon, Timestamp } from '../components'
import {
  listNotificationSinks,
  notificationSinkFailing,
  type NotificationSink,
} from '../features/notifications/notifications-api'
import { appleBusinessSetupHref } from '../features/settings-directory/settings-directory'
import { ConsoleAPIError } from '../lib/console-api-error'
import { consoleHref } from '../lib/console-links'
import type { ConsoleReadOptions } from '../lib/console-poll'
import {
  checkInWarningSentence,
  hasCurrentMaintenanceFailure,
} from '../lib/maintenance-health'
import {
  adeTokenRenewalRunbookHref,
  isRunbookHref,
  tlsRenewalHref,
} from '../lib/runbook-links'
import {
  readFailureCause,
  type ConnectorRead,
} from '../features/settings-setup/connector-status'
import {
  localWarningMessages,
  type ControlPlaneNodes,
} from '../features/system/nodes-api'
import {
  acknowledgeEmergencyAccessEvent,
  getAdvisoryProviderHealth,
  getControlPlaneNodes,
  getCredentialAlarms,
  getEmergencyAccessEvents,
  type AdvisoryProviderHealth,
  type CredentialAlarm,
  type CredentialAlarmRead,
  type EmergencyAccessRead,
} from './platform-health-api'
import { consoleRouteForPath, consoleRouteVisible } from './route-manifest'
import {
  useShellHealthSource,
  type RefreshSharedReads,
} from './shell-health-reads'

export interface PlatformHealthCondition {
  readonly id: string
  readonly message: string
  readonly href: string
  /** Names the link when "Review" would not say where it leads. */
  readonly urgent?: boolean
  readonly linkLabel?: string
  /** Present only for an emergency-use event. */
  readonly occurredAt?: string
  readonly emergencyEventId?: string
  /** The Audit page containing this emergency event has more results. */
  readonly moreEmergencyEvents?: boolean
}

type HealthSource =
  | 'maintenance'
  | 'advisory'
  | 'notification'
  | 'credential'
  | 'emergency'
  | 'nodes'

export function replaceHealthSource(
  current: readonly PlatformHealthCondition[],
  source: HealthSource,
  next: readonly PlatformHealthCondition[],
  requestId?: number,
  latestRequestId?: number,
): readonly PlatformHealthCondition[] {
  if (requestId !== undefined && requestId !== latestRequestId) return current
  const prefix = `${source}:`
  return [...current.filter(({ id }) => !id.startsWith(prefix)), ...next]
}

export function maintenanceHealthConditions(
  domains: readonly MaintenanceHealthDomain[],
): readonly PlatformHealthCondition[] {
  return domains
    .filter(
      (domain) =>
        domain.dueState === 'overdue' ||
        domain.leaseState === 'expired' ||
        hasCurrentMaintenanceFailure(domain) ||
        domain.backlogState === 'possible',
    )
    .map((domain) => ({
      id: `maintenance:${domain.domain}`,
      urgent:
        hasCurrentMaintenanceFailure(domain) || domain.leaseState === 'expired',
      message: `${maintenanceDomainLabel(domain.domain)} maintenance needs attention.`,
      href: '/settings/governance',
    }))
}

// Warnings about an upgrade or a setting stay on the System page.
const nodeConditionMessages = {
  ...localWarningMessages,
  'no-lease-holder': 'No control plane node is running scheduled work.',
  'superseded-waiting':
    'A control plane node on an older release is still serving.',
} as const

/** The reads that must settle and succeed before the strip can say all is well.
 * The node registry needs the same grant as maintenance health. */
export function eligibleHealthSources(access: {
  readonly canReadMaintenance: boolean
  readonly canReadNotifications: boolean
  readonly canReadCredentials: boolean
}): readonly HealthSource[] {
  return [
    'advisory',
    ...(access.canReadMaintenance ? (['maintenance', 'nodes'] as const) : []),
    ...(access.canReadNotifications ? (['notification'] as const) : []),
    ...(access.canReadCredentials ? (['credential'] as const) : []),
  ]
}

export function nodeHealthConditions(
  view: Pick<ControlPlaneNodes, 'warnings' | 'refusedDeviceCount'>,
): readonly PlatformHealthCondition[] {
  const warnings = Object.keys(
    nodeConditionMessages,
  ) as (keyof typeof nodeConditionMessages)[]
  return warnings
    .filter((warning) => view.warnings.includes(warning))
    .map<PlatformHealthCondition>((warning) => ({
      id: `nodes:${warning}`,
      message: nodeConditionMessages[warning],
      href: '/settings/system',
    }))
    .concat(
      view.refusedDeviceCount === undefined
        ? []
        : [
            {
              id: 'nodes:check-in-refused',
              message: checkInWarningSentence(view.refusedDeviceCount),
              href: '/settings/system',
            },
          ],
    )
}

export function advisoryHealthConditions(
  items: readonly AdvisoryProviderHealth[],
): readonly PlatformHealthCondition[] {
  return items
    .filter(({ status }) => status !== 'healthy')
    .map((item) => ({
      id: `advisory:${item.provider}`,
      message: `${item.provider.toUpperCase()} advisory provider is ${item.status}.`,
      href: item.remedyPath,
    }))
}

export function notificationHealthConditions(
  items: readonly NotificationSink[],
): readonly PlatformHealthCondition[] {
  return items
    .filter((item) => item.pausedAt !== null || notificationSinkFailing(item))
    .map((item) => ({
      id: `notification:${item.id}`,
      message:
        item.pausedAt !== null
          ? `${item.kind} notification destination is paused.`
          : `${item.kind} notification destination has a delivery failure after its last success.`,
      href: '/settings/notifications',
    }))
}

const credentialAlarmLabels: Record<
  CredentialAlarm['kind'],
  {
    readonly name: string
    readonly href: string
    readonly linkLabel?: string
  }
> = {
  // The push certificate row in Settings > Setup carries its one action.
  'push-certificate': {
    name: 'MDM push certificate',
    href: '/settings',
  },
  // The console mounts no ADE renewal action: the token is renewed on the
  // host by path, and the runbook walks through it.
  'ade-token': {
    name: 'ADE server token',
    href: adeTokenRenewalRunbookHref,
    linkLabel: 'Renewal runbook',
  },
  // The chain is renewed wherever the public origins terminate TLS, outside
  // the console. The renewal guide explains the affected origins.
  'tls-chain': {
    name: 'TLS certificate chain',
    href: tlsRenewalHref,
    linkLabel: 'Renew server certificates',
  },
  // The replacement key stays in host custody; Setup selects its version.
  'apple-business-api': {
    name: 'Apple Business API key',
    href: appleBusinessSetupHref,
  },
  'apps-and-books-token': {
    name: 'Apps and Books token',
    href: consoleHref('apps-books-setup'),
    linkLabel: 'Manage location tokens',
  },
}
const credentialAlarmWindowDays: Record<
  Exclude<CredentialAlarm['window'], 'expired'>,
  number
> = { '60d': 60, '30d': 30, '14d': 14, '7d': 7 }

function credentialExpiryCondition(
  kind: CredentialAlarm['kind'],
  window: CredentialAlarm['window'],
): PlatformHealthCondition {
  const { name, href, linkLabel } = credentialAlarmLabels[kind]
  return {
    id: `credential:${kind}`,
    message:
      window === 'expired'
        ? `${name} has expired.`
        : `${name} expires within ${credentialAlarmWindowDays[window]} days.`,
    href,
    ...(linkLabel === undefined ? {} : { linkLabel }),
  }
}

// Use the recorded alarm windows. The mounted Dashboard and strip resolve the
// push certificate separately because they also have its expiry record.
export function credentialAlarmHealthConditions(
  read: CredentialAlarmRead,
): readonly PlatformHealthCondition[] {
  return read.alarms.map(({ kind, window }) =>
    credentialExpiryCondition(kind, window),
  )
}

function emergencyHealthConditions({
  events,
  hasMore,
}: EmergencyAccessRead): readonly PlatformHealthCondition[] {
  return events.map(({ eventId, occurredAt }) => ({
    id: `emergency:${eventId}`,
    emergencyEventId: eventId,
    message: 'Emergency access used.',
    // Bound the window by occurrence so newer audit rows cannot displace the
    // event before the exact-ID filter runs. Keep the original precision in
    // the inclusive bound and use the first millisecond after it as the end.
    href: consoleHref('audit-export', undefined, {
      eventId,
      from: occurredAt,
      until: new Date(Date.parse(occurredAt) + 1).toISOString(),
    }),
    occurredAt,
    moreEmergencyEvents: hasMore,
  }))
}

type HealthReadState = 'pending' | 'ok' | 'failed' | 'denied'

const pendingHealthReads: Readonly<Record<HealthSource, HealthReadState>> = {
  maintenance: 'pending',
  advisory: 'pending',
  notification: 'pending',
  credential: 'pending',
  emergency: 'pending',
  nodes: 'pending',
}

/**
 * The conditions the shell polls for, read once and shared by the top-bar pill
 * and the strip, so the two can never disagree about what is failing.
 * `settled` and `unavailable` describe platform checks, not the Audit feed.
 * Audit availability must not change how connector failures are dismissed.
 */
interface PlatformHealthValue {
  readonly conditions: readonly PlatformHealthCondition[]
  readonly settled: boolean
  readonly unavailable: boolean
  readonly emergencyRead?: HealthReadState
  readonly emergencyHasMore?: boolean
}

interface EmergencyAcknowledgements {
  readonly busy: boolean
  readonly error: boolean
  readonly acknowledge?: (ids: readonly string[]) => void
}

const PlatformHealthContext = createContext<
  (PlatformHealthValue & EmergencyAcknowledgements) | null
>(null)

/** Polls the platform health sources and shares the conditions with the shell. */
export function PlatformHealthProvider({
  children,
}: {
  readonly children: ReactNode
}) {
  const { ownerAuthority } = useCapabilities()
  const health = usePlatformHealthConditions()
  const [acknowledged, setAcknowledged] = useState<ReadonlySet<string>>(
    () => new Set(),
  )
  const pending = useRef(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(false)
  const acknowledge = (ids: readonly string[]) => {
    if (!ownerAuthority || pending.current) return
    const selected = health.conditions.filter(
      ({ id, emergencyEventId }) =>
        ids.includes(id) &&
        emergencyEventId !== undefined &&
        !acknowledged.has(id),
    )
    if (selected.length === 0) return
    pending.current = true
    setBusy(true)
    setError(false)
    void Promise.allSettled(
      selected.map(({ emergencyEventId }) =>
        acknowledgeEmergencyAccessEvent(emergencyEventId!),
      ),
    )
      .then((results) => {
        const confirmed = selected.flatMap(({ id }, index) =>
          results[index]?.status === 'fulfilled' ? [id] : [],
        )
        setAcknowledged((current) => new Set([...current, ...confirmed]))
        setError(confirmed.length !== selected.length)
      })
      .finally(() => {
        pending.current = false
        setBusy(false)
      })
  }
  return (
    <PlatformHealthContext
      value={{
        ...health,
        conditions: health.conditions.filter(({ id }) => !acknowledged.has(id)),
        ...(ownerAuthority ? { acknowledge } : {}),
        busy,
        error,
      }}
    >
      {children}
    </PlatformHealthContext>
  )
}

type HealthStripCondition = Omit<PlatformHealthCondition, 'href'> & {
  readonly href: string | null
}

function canReviewHealthCondition(
  { id, href }: PlatformHealthCondition,
  {
    hasCapability,
    deviceGroupScoped,
  }: Pick<CapabilityContextValue, 'hasCapability' | 'deviceGroupScoped'>,
): boolean {
  if (isRunbookHref(href)) return true
  const { pathname } = parsePath(href)
  const route =
    pathname === undefined ? undefined : consoleRouteForPath(pathname)
  if (
    route === undefined ||
    !consoleRouteVisible(route, hasCapability, deviceGroupScoped)
  )
    return false
  // Setup is open, but these links are useful only when its action or panel is available.
  if (id === 'credential:push-certificate')
    return hasCapability('device.approve')
  if (href === appleBusinessSetupHref) return hasCapability('governance.read')
  return true
}

function useAlertLinks() {
  const health = useContext(PlatformHealthContext)
  const access = useCapabilities()
  return (
    health?.conditions.map((condition) => ({
      ...condition,
      href: canReviewHealthCondition(condition, access) ? condition.href : null,
    })) ?? []
  )
}

export function useEmergencyWorkQueue() {
  const health = useContext(PlatformHealthContext)
  const conditions = useAlertLinks()
  return {
    events: conditions.filter(
      ({ emergencyEventId }) => emergencyEventId !== undefined,
    ),
    read: health?.emergencyRead,
    hasMore: health?.emergencyHasMore === true,
    acknowledge: health?.acknowledge,
    busy: health?.busy === true,
    error: health?.error === true,
  }
}

// The destination names the selected live condition, including on pages
// where the service status and this check are independent.
export function AlertContext() {
  const { state, pathname } = useLocation()
  const conditions = useAlertLinks()
  const selected = conditions.find(
    (item) =>
      item.id === state?.platformAlert &&
      item.href &&
      parsePath(item.href).pathname === pathname,
  )
  return selected ? (
    <p role="status" className="platform-alert-context">
      {selected.message}
    </p>
  ) : null
}

function AlertLink({
  condition,
  onFollow,
}: {
  readonly condition: HealthStripCondition
  readonly onFollow?: () => void
}) {
  if (condition.href === null) return null
  const label = condition.linkLabel ?? 'Review'
  return isRunbookHref(condition.href) ? (
    <a href={condition.href} target="_blank" rel="noopener noreferrer">
      {label}
    </a>
  ) : (
    <Link
      to={condition.href}
      state={{ platformAlert: condition.id }}
      onClick={onFollow}
    >
      {condition.occurredAt ? 'Open Audit log' : label}
    </Link>
  )
}

/** The session-dismissible strip for the conditions the shell shares. */
export function HealthBanner() {
  const health = useContext(PlatformHealthContext)
  const conditions = useAlertLinks()
  if (health === null) return null
  return (
    <DismissibleHealthStrip
      conditions={conditions.filter(isUrgent)}
      settled={health.settled && !health.unavailable}
      onDismissEvents={health.busy ? undefined : health.acknowledge}
      emergencyError={health.error}
    />
  )
}

/** The top-bar pill for the conditions the shell shares. */
export function ShellHealthPill() {
  const conditions = useAlertLinks()
  const health = useContext(PlatformHealthContext)
  if (health === null) return null
  return (
    <HealthPill
      conditions={conditions}
      readState={
        health.unavailable
          ? 'unavailable'
          : health.settled
            ? 'checked'
            : 'checking'
      }
    />
  )
}

function usePlatformHealthConditions(): PlatformHealthValue {
  const {
    hasCapability,
    sessionIdentity,
    deviceGroupScoped,
    appleMDMDisabled,
  } = useCapabilities()
  const { generation, publish, onRefreshRequest, pushExpiry } =
    useShellHealthSource()
  // The location each shared read is issued under: a page that mounts where a
  // read was already issued needs no second one. The router replaces the
  // location object on every navigation, so its identity marks one visit.
  const currentLocation = useLocation()
  const location = useRef<object>(currentLocation)
  useLayoutEffect(() => {
    location.current = currentLocation
  }, [currentLocation])
  const canReadMaintenance =
    !deviceGroupScoped && hasCapability('governance.read', 'fleet')
  const canReadNotifications =
    !deviceGroupScoped && hasCapability('notifications.manage', 'fleet')
  const canReadCredentials =
    !appleMDMDisabled &&
    !deviceGroupScoped &&
    hasCapability('fleet.read', 'fleet')
  const canReadEmergency =
    !deviceGroupScoped && hasCapability('audit.read', 'fleet')
  const scope = {
    sessionIdentity,
    generation,
    canReadMaintenance,
    canReadNotifications,
    canReadCredentials,
    canReadEmergency,
  }
  const initialHealth = () => ({
    ...scope,
    conditions: [] as readonly PlatformHealthCondition[],
    reads: pendingHealthReads,
  })
  const [health, setHealth] = useState(initialHealth)
  // Reset during render so neither the strip nor the shared reads can display
  // facts from the previous session or shared-read generation.
  if (
    health.generation !== generation ||
    health.sessionIdentity !== sessionIdentity
  ) {
    setHealth(initialHealth())
  } else if (
    health.canReadMaintenance !== canReadMaintenance ||
    health.canReadNotifications !== canReadNotifications ||
    health.canReadCredentials !== canReadCredentials ||
    health.canReadEmergency !== canReadEmergency
  ) {
    setHealth({
      conditions: health.conditions.filter(
        ({ id }) =>
          (canReadMaintenance ||
            !(id.startsWith('maintenance:') || id.startsWith('nodes:'))) &&
          (canReadNotifications || !id.startsWith('notification:')) &&
          (canReadCredentials || !id.startsWith('credential:')) &&
          (canReadEmergency || !id.startsWith('emergency:')),
      ),
      // A source whose grant changed is read afresh, never carried over.
      reads: {
        ...health.reads,
        ...(health.canReadMaintenance !== canReadMaintenance
          ? { maintenance: 'pending' as const, nodes: 'pending' as const }
          : {}),
        ...(health.canReadNotifications !== canReadNotifications
          ? { notification: 'pending' as const }
          : {}),
        ...(health.canReadCredentials !== canReadCredentials
          ? { credential: 'pending' as const }
          : {}),
        ...(health.canReadEmergency !== canReadEmergency
          ? { emergency: 'pending' as const }
          : {}),
      },
      ...scope,
    })
  }

  // Invalidate queued network callbacks at the commit of an authority change,
  // rather than waiting for passive effect cleanup.
  useLayoutEffect(() => {
    if (deviceGroupScoped) return
    let active = true
    const latest: Record<HealthSource, number> = {
      maintenance: 0,
      advisory: 0,
      notification: 0,
      credential: 0,
      emergency: 0,
      nodes: 0,
    }
    const pending: Record<HealthSource, boolean> = {
      maintenance: false,
      advisory: false,
      notification: false,
      credential: false,
      emergency: false,
      nodes: false,
    }
    const issuedAt: Partial<Record<HealthSource, object>> = {}
    const refusedThrough: Partial<Record<HealthSource, number>> = {}
    function updateHealth(update: (current: typeof health) => typeof health) {
      setHealth((current) =>
        current.generation === generation &&
        current.sessionIdentity === sessionIdentity
          ? update(current)
          : current,
      )
    }
    // The alarm and sink reads are shared with the connector status pages, so
    // they never repeat them; each is tagged with the generation (session and
    // grants) it was issued under.
    function read<T>(
      source: HealthSource,
      promise: Promise<T>,
      conditionsFor: (value: T) => readonly PlatformHealthCondition[],
      share?: (read: ConnectorRead<T>) => void,
    ) {
      const requestId = ++latest[source]
      pending[source] = true
      issuedAt[source] = location.current
      void promise.then(
        (value) => {
          if (requestId === latest[source]) pending[source] = false
          if (
            !active ||
            requestId !== latest[source] ||
            requestId <= (refusedThrough[source] ?? 0)
          )
            return
          share?.({ kind: 'ready', value })
          updateHealth((current) => ({
            ...current,
            reads: { ...current.reads, [source]: 'ok' },
            conditions: replaceHealthSource(
              current.conditions,
              source,
              conditionsFor(value),
              requestId,
              latest[source],
            ),
          }))
        },
        (error: unknown) => {
          if (requestId === latest[source]) pending[source] = false
          if (!active) return
          const failure = sharedHealthFailure(error)
          const denied = failure.kind === 'denied'
          if (share !== undefined && denied) {
            // A refusal is authority evidence, not a transient result to be
            // reordered by the poll counter. Only a fresh read may restore facts.
            refusedThrough[source] = latest[source]
          } else if (
            requestId !== latest[source] ||
            requestId <= (refusedThrough[source] ?? 0)
          ) {
            return
          }
          share?.(failure)
          updateHealth((current) => ({
            ...current,
            reads: {
              ...current.reads,
              [source]: denied ? 'denied' : 'failed',
            },
            conditions: denied
              ? replaceHealthSource(current.conditions, source, [])
              : current.conditions,
          }))
        },
      )
    }
    const readMaintenance = (options?: ConsoleReadOptions) =>
      read(
        'maintenance',
        createOwnerApiClient()
          .getMaintenanceHealth(options)
          .then(({ domains }) => domains),
        maintenanceHealthConditions,
        (shared) => publish(generation, 'maintenanceHealth', shared),
      )
    const readNotifications = (options?: ConsoleReadOptions) =>
      read(
        'notification',
        listNotificationSinks(options),
        notificationHealthConditions,
        (shared) => publish(generation, 'notificationSinks', shared),
      )
    const readCredentials = (options?: ConsoleReadOptions) =>
      read(
        'credential',
        getCredentialAlarms(options),
        credentialAlarmHealthConditions,
        (shared) => publish(generation, 'alarms', shared),
      )
    const refresh = (options?: ConsoleReadOptions, returning = false) => {
      if (document.hidden) return
      // A slow source must neither queue another timer read nor stall the
      // other sources. A foreground refresh still rechecks authority.
      const due = (source: HealthSource) =>
        returning || !options?.background || !pending[source]
      if (canReadMaintenance && due('maintenance')) readMaintenance(options)
      if (due('advisory'))
        read(
          'advisory',
          getAdvisoryProviderHealth(options),
          advisoryHealthConditions,
        )
      if (canReadNotifications && due('notification'))
        readNotifications(options)
      if (canReadCredentials && due('credential')) readCredentials(options)
      if (canReadEmergency && due('emergency'))
        read(
          'emergency',
          getEmergencyAccessEvents(options),
          emergencyHealthConditions,
        )
      // The registry needs the same grant as maintenance health.
      if (canReadMaintenance && due('nodes'))
        read('nodes', getControlPlaneNodes(options), nodeHealthConditions)
    }
    // A page that shows the shared reads asks for them when it mounts. A
    // read in flight, or one already issued since the last navigation,
    // answers it: a first load reads once, an in-document visit once more.
    const stale = (source: HealthSource) =>
      !pending[source] && issuedAt[source] !== location.current
    const refreshShared: RefreshSharedReads = (only) => {
      if (document.hidden) return
      if (only === 'maintenanceHealth') {
        if (canReadMaintenance && stale('maintenance')) readMaintenance()
        return
      }
      if (canReadNotifications && stale('notification')) readNotifications()
      if (canReadCredentials && stale('credential')) readCredentials()
    }
    refresh()
    const removeRefresh = onRefreshRequest(refreshShared)
    const stop = scheduleConsolePoll((options, returning) =>
      refresh(options, returning),
    )
    return () => {
      active = false
      removeRefresh()
      stop()
    }
  }, [
    canReadMaintenance,
    canReadNotifications,
    canReadCredentials,
    canReadEmergency,
    deviceGroupScoped,
    sessionIdentity,
    generation,
    publish,
    onRefreshRequest,
  ])

  if (deviceGroupScoped) {
    return {
      conditions: [],
      settled: true,
      unavailable: false,
    }
  }

  const visibleConditions = health.conditions.filter(
    ({ id }) =>
      (canReadMaintenance ||
        !(id.startsWith('maintenance:') || id.startsWith('nodes:'))) &&
      (canReadNotifications || !id.startsWith('notification:')) &&
      (canReadCredentials || !id.startsWith('credential:')) &&
      (pushExpiry === null || id !== 'credential:push-certificate') &&
      (canReadEmergency || !id.startsWith('emergency:')),
  )
  const pushWindow = pushExpiry?.window
  if (canReadCredentials && pushWindow !== undefined)
    visibleConditions.push(
      credentialExpiryCondition('push-certificate', pushWindow),
    )
  const eligible = eligibleHealthSources({
    canReadMaintenance,
    canReadNotifications,
    canReadCredentials,
  })
  return {
    conditions: visibleConditions,
    emergencyRead: canReadEmergency ? health.reads.emergency : undefined,
    emergencyHasMore: visibleConditions.some(
      ({ moreEmergencyEvents }) => moreEmergencyEvents === true,
    ),
    settled: eligible.every((source) => health.reads[source] !== 'pending'),
    unavailable:
      (canReadCredentials && typeof pushExpiry?.evidence === 'string') ||
      eligible.some(
        (source) =>
          health.reads[source] === 'failed' ||
          health.reads[source] === 'denied',
      ),
  }
}

const healthDismissalStorageKey = 'brewmdm.platform-health.dismissed'
type HealthDismissalStorage = Pick<
  Storage,
  'getItem' | 'setItem' | 'removeItem'
>

/** One identity for a set of failing conditions: their ids, sorted and joined. */
export function healthStripKey(
  conditions: readonly Pick<PlatformHealthCondition, 'id'>[],
): string {
  return conditions
    .map(({ id }) => id)
    .sort()
    .join('\n')
}

function sessionDismissalStorage(): HealthDismissalStorage | null {
  try {
    return typeof window === 'undefined' ? null : window.sessionStorage
  } catch {
    // Storage may be unavailable in a privacy-restricted browser context.
    return null
  }
}

/**
 * Whether the conditions showing end an earlier dismissal. Once every source
 * has answered, any different set does. Before that the set is only partly
 * known, so a subset of what was dismissed proves nothing (each source
 * publishes on its own): only a condition the dismissal never covered ends it.
 */
export function dismissalEnds(
  dismissedKey: string,
  key: string,
  complete: boolean,
): boolean {
  if (key === dismissedKey) return false
  // No conditions is a healthy platform only once every source has answered;
  // before that it is just the state before the first read.
  if (key === '') return complete
  if (complete) return true
  const dismissed = new Set(dismissedKey.split('\n'))
  return key.split('\n').some((id) => !dismissed.has(id))
}

/** The dismissal to hold after the conditions showing are `key`. */
export function nextDismissedKey(
  dismissedKey: string | null,
  key: string,
  complete: boolean,
): string | null {
  return dismissedKey !== null && dismissalEnds(dismissedKey, key, complete)
    ? null
    : dismissedKey
}

export function readDismissedHealthStrip(
  storage: HealthDismissalStorage | null,
): string | null {
  try {
    return storage?.getItem(healthDismissalStorageKey) ?? null
  } catch {
    return null
  }
}

/**
 * The strip with a dismiss control. Dismissing hides it for the browser
 * session, for exactly the set of conditions that was showing: a different
 * failing set shows it again.
 */
export function DismissibleHealthStrip({
  conditions,
  settled = true,
  storage = sessionDismissalStorage(),
  onDismissEvents,
  emergencyError = false,
}: {
  readonly conditions: readonly HealthStripCondition[]
  /** Every source has answered, so the conditions are the whole set. */
  readonly settled?: boolean
  readonly storage?: HealthDismissalStorage | null
  readonly onDismissEvents?: (ids: readonly string[]) => void
  readonly emergencyError?: boolean
}) {
  // An emergency event never ends or shares the general health dismissal.
  const healthConditions = conditions.filter(
    ({ occurredAt }) => occurredAt === undefined,
  )
  const key = healthStripKey(healthConditions)
  const [dismissedKey, setDismissedKey] = useState(() =>
    readDismissedHealthStrip(storage),
  )
  const [seenKey, setSeenKey] = useState('')
  // No conditions is the state before the first read as well as a healthy
  // one: it ends an earlier dismissal only once every source has settled, so a
  // failure that recurs after a confirmed healthy interval shows again. Until
  // then the set may be incomplete (dismissalEnds).
  const seen = `${settled}|${key}`
  if (seen !== seenKey) {
    setSeenKey(seen)
    const next = nextDismissedKey(dismissedKey, key, settled)
    if (next !== dismissedKey) setDismissedKey(next)
  }
  useEffect(() => {
    if (dismissedKey !== null) return
    try {
      storage?.removeItem(healthDismissalStorageKey)
    } catch {
      // Nothing to clear when storage is unavailable.
    }
  }, [dismissedKey, storage])
  // An incomplete subset of what was dismissed stays hidden with it.
  const hideHealth =
    key !== '' &&
    dismissedKey !== null &&
    !dismissalEnds(dismissedKey, key, settled)
  const dismissHealth = () => {
    try {
      storage?.setItem(healthDismissalStorageKey, key)
    } catch {
      // The strip still hides for this page view.
    }
    setDismissedKey(key)
  }
  return (
    <HealthStrip
      conditions={
        hideHealth
          ? conditions.filter(({ occurredAt }) => occurredAt !== undefined)
          : conditions
      }
      onDismiss={hideHealth || key === '' ? undefined : dismissHealth}
      onDismissEvents={onDismissEvents}
      emergencyError={emergencyError}
    />
  )
}

/**
 * The top-bar platform health pill: one status word, with the count when
 * something needs attention. The count opens the full list of current checks.
 */
export function HealthPill({
  conditions,
  readState = 'checked',
}: {
  readonly conditions: readonly HealthStripCondition[]
  /**
   * Whether the health reads have answered: OK is reserved for a platform
   * every source confirmed, never for one still being read or unreachable.
   */
  readonly readState?: 'checked' | 'checking' | 'unavailable'
}) {
  const [open, setOpen] = useState(false)
  const count = conditions.length
  // Losing access closes the sheet even if a later read restores an alert.
  if (open && count === 0) setOpen(false)
  const state =
    count > 0
      ? ({ status: 'warn', label: 'WARN' } as const)
      : readState === 'unavailable'
        ? ({ status: 'info', label: 'Unavailable' } as const)
        : readState === 'checking'
          ? ({ status: 'queued', label: 'Checking' } as const)
          : ({ status: 'ok', label: 'OK' } as const)
  const note =
    count > 0 ? `${count} ${count === 1 ? 'needs' : 'need'} attention` : ''
  if (count > 0)
    return (
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetTrigger
          className="platform-health-pill"
          aria-label={`Platform health WARN ${note}, open alerts`}
        >
          <StatusWord {...state} /> <span>{count}</span>
          <span className="platform-health-pill__note">
            {count === 1 ? 'needs' : 'need'} attention
          </span>
        </SheetTrigger>
        <SheetContent className="platform-alert-list">
          <SheetTitle>Platform alerts</SheetTitle>
          <ul>
            {conditions.map((item) => (
              <li key={item.id}>
                {item.message}{' '}
                {item.occurredAt && (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: item.occurredAt }}
                  />
                )}{' '}
                <AlertLink condition={item} onFollow={() => setOpen(false)} />
              </li>
            ))}
          </ul>
        </SheetContent>
      </Sheet>
    )
  return (
    <Link
      className="platform-health-pill"
      to="/settings/system"
      aria-label={`Platform health ${readState === 'checked' ? state.label : state.label.toLowerCase()}, open System settings`}
    >
      <StatusWord {...state} />
    </Link>
  )
}

function isUrgent({ id, urgent, occurredAt }: HealthStripCondition) {
  if (urgent !== undefined) return urgent
  return (
    occurredAt !== undefined ||
    id.startsWith('credential:') ||
    id.startsWith('maintenance:') ||
    (id.startsWith('nodes:') &&
      ![
        'nodes:clock-step',
        'nodes:tls-unobserved',
        'nodes:superseded-waiting',
      ].includes(id))
  )
}

/**
 * The platform health strip shows warnings even when a caller supplies no
 * link for them. It carries a dismiss control when the caller handles dismissal.
 */
export function HealthStrip({
  conditions,
  onDismiss,
  onDismissEvents,
  emergencyError = false,
}: {
  readonly conditions: readonly HealthStripCondition[]
  readonly onDismiss?: () => void
  readonly onDismissEvents?: (ids: readonly string[]) => void
  readonly emergencyError?: boolean
}) {
  if (conditions.length === 0) return null
  const health = conditions.filter(({ occurredAt }) => occurredAt === undefined)
  const emergency = conditions.filter(
    ({ occurredAt }) => occurredAt !== undefined,
  )
  // Audit returns newest first. Filtering preserves its timestamp and ID order,
  // including when two event times differ by less than a millisecond.
  const latest = emergency[0]
  const count = emergency.length
  const urgent = health.filter(isUrgent)
  if (urgent.length === 0 && count === 0) return null
  return (
    <section
      className="platform-health-banner"
      aria-labelledby="platform-health-title"
    >
      <Icon name="triangle-alert" size={18} />
      <div>
        <h2 className="sr-only" id="platform-health-title">
          Platform health needs attention
        </h2>
        <ul>
          {urgent.map((condition) => (
            <li key={condition.id}>
              {condition.message} <AlertLink condition={condition} />
            </li>
          ))}
          {latest?.occurredAt === undefined ? null : (
            <li>
              {`${count} emergency access ${count === 1 ? 'event' : 'events'}${latest.moreEmergencyEvents ? ' shown' : ''}. Latest: `}
              <Timestamp
                value={{ kind: 'rfc3339', value: latest.occurredAt }}
              />{' '}
              {latest.href === null ? null : (
                <Link to={latest.href}>Open Audit log</Link>
              )}
              {onDismissEvents === undefined ? null : (
                <>
                  {' '}
                  <button
                    className="platform-health-banner__dismiss"
                    type="button"
                    onClick={() =>
                      onDismissEvents(emergency.map(({ id }) => id))
                    }
                  >
                    {count === 1 ? 'Acknowledge alert' : 'Acknowledge alerts'}
                  </button>
                </>
              )}
            </li>
          )}
        </ul>
        {emergencyError && (
          <p role="alert">
            The acknowledgement could not be recorded. Try again.
          </p>
        )}
      </div>
      {onDismiss === undefined ? null : (
        <button
          className="platform-health-banner__dismiss"
          type="button"
          onClick={onDismiss}
        >
          Hide strip
        </button>
      )}
    </section>
  )
}

/**
 * What a failed alarm or sink read shares: a refusal clears the shared value,
 * as it clears the strip's conditions; any other failure carries its cause.
 */
export function sharedHealthFailure(error: unknown): ConnectorRead<never> {
  return isDeniedHealthRead(error)
    ? { kind: 'denied' }
    : { kind: 'failed', cause: readFailureCause(error) }
}

function isDeniedHealthRead(error: unknown): boolean {
  const status =
    error instanceof OwnerApiError
      ? error.status
      : error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
        ? error.cause.status
        : null
  return status === 401 || status === 403
}

function maintenanceDomainLabel(
  domain: MaintenanceHealthDomain['domain'],
): string {
  return domain.replaceAll('_', ' ')
}
