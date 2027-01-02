import {
  pendingHomebrew,
  pendingManagedApps,
} from '../requests/pending-requests'
import { useEffect, useMemo, useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { reportUnauthenticated } from '../../lib/session-signal'
import { exactKeys } from '../../lib/wire-json'
import { scheduleConsolePoll } from '../../lib/use-console-poll'
import { getRemediationSettings } from '../remediation/remediation-api'
import { createCatalogueRequestsApiClient } from '../requests/requests-api'

type AttentionRead<T> =
  | { readonly kind: 'loading' | 'failed' }
  | { readonly kind: 'ready'; readonly value: T; readonly readAt: string }

function useAttentionRead<T>(
  identity: object,
  enabled: boolean,
  read: (options: ConsoleReadOptions) => Promise<T>,
): AttentionRead<T> | undefined {
  const scope = useMemo(() => ({ identity, enabled }), [identity, enabled])
  const [result, setResult] = useState<{
    scope: typeof scope
    read: AttentionRead<T>
  } | null>(null)
  useEffect(() => {
    if (!scope.enabled) return
    let active = true
    let pending = false
    async function refresh(options: ConsoleReadOptions) {
      if (!active || pending) return
      pending = true
      try {
        const value = await read(options)
        if (active)
          setResult({
            scope,
            read: { kind: 'ready', value, readAt: new Date().toISOString() },
          })
      } catch {
        // A failed read is not an empty queue or a clear halt. Drop the old
        // observation, including when the server refuses a previously allowed read.
        if (active) setResult({ scope, read: { kind: 'failed' } })
      } finally {
        pending = false
      }
    }
    void Promise.resolve().then(() => refresh({}))
    const stop = scheduleConsolePoll((options) => {
      void refresh(options)
    })
    return () => {
      active = false
      stop()
    }
  }, [read, scope])
  return !enabled
    ? undefined
    : result?.scope === scope
      ? result.read
      : { kind: 'loading' }
}

async function readCataloguePending(options: ConsoleReadOptions) {
  const page = await pendingHomebrew(
    createCatalogueRequestsApiClient(),
    options,
  )
  return { count: page.items.length, more: page.nextCursor !== null }
}
async function readManagedAppsPending(options: ConsoleReadOptions) {
  const page = await pendingManagedApps(
    createOwnerApiClient().selfService,
    options,
  )
  return { count: page.items.length, more: page.nextCursor !== null }
}

async function readRemediationHalt(options: ConsoleReadOptions) {
  return (await getRemediationSettings(options)).failureHalted
}

async function readHaltedRolloutCount(options: ConsoleReadOptions) {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) {
    reportUnauthenticated()
    throw ConsoleAPIError.fromHTTPStatus(401)
  }
  const response = await fetch(
    '/api/v1/mdm/configuration-rollouts?status=halted',
    {
      headers: {
        Accept: 'application/json',
        'X-CSRF-Token': csrf,
        ...consolePollHeaders(options.background),
      },
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
    },
  )
  if (!response.ok) {
    if (response.status === 401) reportUnauthenticated()
    throw await ConsoleAPIError.fromHTTPResponse(response)
  }
  const data: unknown = await response.json()
  if (
    !exactKeys(data, ['items', 'haltedCount', 'truncated']) ||
    !Array.isArray(data.items) ||
    typeof data.truncated !== 'boolean' ||
    typeof data.haltedCount !== 'number' ||
    !Number.isSafeInteger(data.haltedCount) ||
    data.haltedCount < 0
  )
    throw ConsoleAPIError.invalidResponse()
  return data.haltedCount
}

/** Independent page-local snapshots; each follows its destination's read authority. */
export function useDashboardAttentionReads() {
  const {
    sessionIdentity,
    hasCapability,
    hasFleetCapability,
    deviceGroupScoped,
    appleMDMDisabled,
  } = useCapabilities()
  const catalogue = useAttentionRead(
    sessionIdentity,
    !deviceGroupScoped && hasCapability('catalogue.requests.read', 'fleet'),
    readCataloguePending,
  )
  const managedApps = useAttentionRead(
    sessionIdentity,
    !deviceGroupScoped &&
      !appleMDMDisabled &&
      hasCapability('fleet.read', 'fleet'),
    readManagedAppsPending,
  )
  const remediation = useAttentionRead(
    sessionIdentity,
    !deviceGroupScoped && hasCapability('remediation.manage', 'fleet'),
    readRemediationHalt,
  )
  const rollouts = useAttentionRead(
    sessionIdentity,
    !deviceGroupScoped &&
      !appleMDMDisabled &&
      hasFleetCapability('fleet.read', 'operations.read'),
    readHaltedRolloutCount,
  )
  return { catalogue, managedApps, remediation, rollouts }
}

export type DashboardAttentionReads = ReturnType<
  typeof useDashboardAttentionReads
>
