import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import type { FleetDashboard, MaintenanceHealthDomain } from '../admin-api'
import { useCapabilities } from '../auth/CapabilityContext'
import {
  decidePushExpiry,
  type PushExpiryDecision,
} from '../features/dashboard/push-expiry'
import type { ConnectorRead } from '../features/settings-setup/connector-status'
import type { NotificationSink } from '../features/notifications/notifications-api'
import type { CredentialAlarmRead } from './platform-health-api'

/** A retained value still describes the last read, not the failed refresh. */
type SharedHealthRead<T> = ConnectorRead<T> & { readonly retained?: true }

/**
 * The platform health reads the shell already polls for the health strip,
 * shared with the pages that show connector status so they never repeat them.
 */
export interface ShellHealthReads {
  readonly alarms: SharedHealthRead<CredentialAlarmRead>
  readonly notificationSinks: SharedHealthRead<readonly NotificationSink[]>
  readonly maintenanceHealth: SharedHealthRead<
    readonly MaintenanceHealthDomain[]
  >
}

export type ShellHealthReadKey = keyof ShellHealthReads

interface DashboardPushObservation {
  readonly record: FleetDashboard['mdmPushExpiry']
  readonly sampledAt: Date
}

type RegisterDashboardPush = (
  generation: object,
  fleetRefusal: object | null,
  observation: DashboardPushObservation,
) => () => void

/** The capability each shared read needs, the same ones the health strip checks. */
export const shellHealthReadCapabilities = {
  alarms: 'fleet.read',
  notificationSinks: 'notifications.manage',
  maintenanceHealth: 'governance.read',
} as const

/**
 * One generation of shared reads: a session and the grants it holds. Any
 * change starts a new generation with nothing read, so no earlier fact
 * survives it.
 */
export interface ShellHealthState {
  readonly generation: object
  readonly identity: object
  readonly granted: Readonly<Record<ShellHealthReadKey, boolean>>
  readonly reads: ShellHealthReads
  // Changes on every refusal, including one batched with a later successful read.
  readonly fleetRefusal: object | null
  readonly dashboardPush: DashboardPushObservation | null
}

export function shellHealthState(
  identity: object,
  granted: Readonly<Record<ShellHealthReadKey, boolean>>,
): ShellHealthState {
  return {
    generation: {},
    identity,
    granted,
    reads: initialReads(granted),
    fleetRefusal: null,
    dashboardPush: null,
  }
}

function initialReads(
  granted: Readonly<Record<ShellHealthReadKey, boolean>>,
): ShellHealthReads {
  return {
    alarms: granted.alarms ? { kind: 'loading' } : { kind: 'denied' },
    notificationSinks: granted.notificationSinks
      ? { kind: 'loading' }
      : { kind: 'denied' },
    maintenanceHealth: granted.maintenanceHealth
      ? { kind: 'loading' }
      : { kind: 'denied' },
  }
}

/**
 * A later failure keeps the last value read, as the health strip keeps its
 * last conditions; a failure with nothing read before it is reported. A
 * refusal (denied) replaces the last value, as the strip clears its
 * conditions.
 */
export function settledShellRead<T>(
  previous: ConnectorRead<T>,
  next: ConnectorRead<T>,
): ConnectorRead<T> {
  return next.kind === 'failed' && previous.kind === 'ready' ? previous : next
}

/**
 * Applies one settled read. `generation` is the one current when the read was
 * issued: a read issued under an earlier session or grant set is refused, so
 * an older reply can never overwrite a newer one.
 */
export function publishShellRead<K extends ShellHealthReadKey>(
  state: ShellHealthState,
  generation: object,
  key: K,
  read: ShellHealthReads[K],
): ShellHealthState {
  if (state.generation !== generation || !state.granted[key]) return state
  const settled = settledShellRead(
    state.reads[key] as ConnectorRead<unknown>,
    read as ConnectorRead<unknown>,
  )
  return {
    ...state,
    ...(key === 'alarms' && read.kind === 'denied'
      ? { fleetRefusal: {}, dashboardPush: null }
      : {}),
    reads: {
      ...state.reads,
      [key]:
        read.kind === 'failed' && settled.kind === 'ready'
          ? { ...settled, retained: true }
          : settled,
    },
  }
}

/** Publishes one settled read issued under `generation`. */
export type ShellHealthPublish = <K extends ShellHealthReadKey>(
  generation: object,
  key: K,
  read: ShellHealthReads[K],
) => void

/** The health strip's side of the shared reads. */
export interface ShellHealthSource {
  /** The generation every read issued now belongs to. */
  readonly generation: object
  readonly publish: ShellHealthPublish
  readonly pushExpiry: PushExpiryDecision | null
  /** Registers the strip's refresh of the shared reads; returns its removal. */
  readonly onRefreshRequest: (refresh: RefreshSharedReads) => () => void
}

/**
 * Reads the connector reads again, or only maintenance health when the
 * Dashboard asks, so that no other page adds a maintenance read.
 */
export type RefreshSharedReads = (only?: 'maintenanceHealth') => void

const ShellHealthReadsContext = createContext<
  | (ShellHealthSource & {
      readonly reads: ShellHealthReads
      readonly requestRefresh: RefreshSharedReads
      readonly fleetRefusal: object | null
      readonly registerDashboardPush: RegisterDashboardPush
    })
  | null
>(null)

/**
 * Holds the shared reads for one session and grant set, and passes a page's
 * request for fresh ones to the health strip that issues them.
 */
export function ShellHealthReadsProvider({
  children,
}: {
  readonly children: ReactNode
}) {
  const {
    sessionIdentity,
    hasCapability,
    deviceGroupScoped,
    appleMDMDisabled,
  } = useCapabilities()
  const alarms =
    !appleMDMDisabled &&
    !deviceGroupScoped &&
    hasCapability(shellHealthReadCapabilities.alarms, 'fleet')
  const notificationSinks =
    !deviceGroupScoped &&
    hasCapability(shellHealthReadCapabilities.notificationSinks, 'fleet')
  const maintenanceHealth =
    !deviceGroupScoped &&
    hasCapability(shellHealthReadCapabilities.maintenanceHealth, 'fleet')
  const granted = { alarms, notificationSinks, maintenanceHealth }
  const [state, setState] = useState<ShellHealthState>(() =>
    shellHealthState(sessionIdentity, granted),
  )
  let current = state
  if (
    state.identity !== sessionIdentity ||
    state.granted.alarms !== alarms ||
    state.granted.notificationSinks !== notificationSinks ||
    state.granted.maintenanceHealth !== maintenanceHealth
  ) {
    current = shellHealthState(sessionIdentity, granted)
    setState(current)
  }
  const publish = useCallback<ShellHealthPublish>((generation, key, read) => {
    setState((latest) => publishShellRead(latest, generation, key, read))
  }, [])
  const refreshers = useRef(new Set<RefreshSharedReads>())
  const onRefreshRequest = useCallback((refresh: RefreshSharedReads) => {
    refreshers.current.add(refresh)
    return () => {
      refreshers.current.delete(refresh)
    }
  }, [])
  const requestRefresh = useCallback<RefreshSharedReads>((only) => {
    for (const refresh of refreshers.current) refresh(only)
  }, [])
  const registerDashboardPush = useCallback<RegisterDashboardPush>(
    (generation, fleetRefusal, observation) => {
      setState((latest) =>
        latest.generation === generation &&
        latest.fleetRefusal === fleetRefusal &&
        latest.granted.alarms &&
        (fleetRefusal === null || latest.reads.alarms.kind === 'ready')
          ? { ...latest, dashboardPush: observation }
          : latest,
      )
      return () => {
        setState((latest) =>
          latest.dashboardPush === observation
            ? { ...latest, dashboardPush: null }
            : latest,
        )
      }
    },
    [],
  )
  const { generation, fleetRefusal, dashboardPush } = current
  const reads = useMemo<ShellHealthReads>(
    () =>
      appleMDMDisabled && hasCapability(shellHealthReadCapabilities.alarms)
        ? { ...current.reads, alarms: { kind: 'not-read' } }
        : current.reads,
    [appleMDMDisabled, hasCapability, current.reads],
  )
  const pushExpiry = useMemo(
    () =>
      decidePushExpiry(
        dashboardPush?.record,
        reads.alarms,
        dashboardPush?.sampledAt ?? null,
      ),
    [dashboardPush, reads.alarms],
  )
  const value = useMemo(
    () => ({
      reads,
      generation,
      publish,
      onRefreshRequest,
      requestRefresh,
      fleetRefusal,
      registerDashboardPush,
      pushExpiry,
    }),
    [
      reads,
      generation,
      publish,
      onRefreshRequest,
      requestRefresh,
      fleetRefusal,
      registerDashboardPush,
      pushExpiry,
    ],
  )
  return (
    <ShellHealthReadsContext value={value}>{children}</ShellHealthReadsContext>
  )
}

/**
 * The shared reads, read again once when the asking page mounts: they would
 * otherwise wait for the strip's next poll. Only pages inside the console
 * shell may ask for them.
 */
export function useShellHealthReads(): ShellHealthReads {
  const { reads, requestRefresh } = useShellHealthContext()
  useEffect(() => {
    requestRefresh()
  }, [requestRefresh])
  return reads
}

function useShellHealthContext() {
  const value = useContext(ShellHealthReadsContext)
  if (value === null) throw new Error('ShellHealthReadsProvider is required')
  return value
}

/** Access the Dashboard decision without requesting another connector read. */
export function useDashboardShellHealth() {
  return useShellHealthContext()
}

const unshared: ShellHealthSource = {
  generation: {},
  pushExpiry: null,
  publish: () => {},
  onRefreshRequest: () => () => {},
}

/** The health strip's source; without the shell provider nothing is shared. */
export function useShellHealthSource(): ShellHealthSource {
  return useContext(ShellHealthReadsContext) ?? unshared
}
