import { useEffect, useMemo, useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import type { ConsoleReadOptions } from '../../lib/console-poll'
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
  const page = await createCatalogueRequestsApiClient().listRequests(
    { state: 'pending' },
    options,
  )
  return {
    count: page.items.filter(({ state }) => state === 'pending').length,
    more: page.nextCursor !== null,
  }
}

async function readManagedAppsPending(options: ConsoleReadOptions) {
  const page = await createOwnerApiClient().selfService.readRequests(
    undefined,
    undefined,
    options,
    { state: 'awaiting-approval' },
  )
  return {
    count: page.items.filter(({ state }) => state === 'awaiting-approval')
      .length,
    more: page.nextCursor !== null,
  }
}

async function readRemediationHalt(options: ConsoleReadOptions) {
  return (await getRemediationSettings(options)).failureHalted
}

/** Independent page-local snapshots; each follows its destination's read authority. */
export function useDashboardAttentionReads() {
  const {
    sessionIdentity,
    hasCapability,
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
  return { catalogue, managedApps, remediation }
}

export type DashboardAttentionReads = ReturnType<
  typeof useDashboardAttentionReads
>
