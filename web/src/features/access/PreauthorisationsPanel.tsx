import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { Link } from 'react-router'
import {
  Button,
  Input,
  NativeSelect,
  NativeSelectOption,
  StatusWord,
} from '@m7kni/ui'
import {
  ConfirmWithBlastRadius,
  EntityPicker,
  FilterBar,
  Table,
  Timestamp,
  validateUUIDIdentifier,
} from '../../components'
import { consoleHref } from '../../lib/console-links'
import { CreateDrawer } from '../../components/create-drawer'
import {
  AccessDetails,
  AccessField,
  AccessStatus,
  accessActionsClassName,
  accessCopyClassName,
  authorisationStatus,
} from './access-presentation'
import { useCapabilities } from '../../auth/CapabilityContext'
import { BulkBar } from '../enrolment-hub/BulkBar'
import { toggledSelection } from '../enrolment-hub/enrolment-hub'
import {
  createDeviceGroupsAPI,
  type DeviceGroup,
} from '../fleet/device-groups-api'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  consoleAPIErrorRetryable,
  consoleHTTPStatusMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

type AuthorizationState =
  'active' | 'reserved' | 'consumed' | 'revoked' | 'expired'
export interface Preauthorisation {
  readonly id: string
  readonly mintBatchId: string
  readonly batchSize: number
  readonly targetGroupId: string
  readonly targetGroupName: string
  readonly expiresAt: string
  readonly createdAt: string
  readonly reservedAt: string | null
  readonly consumedAt: string | null
  readonly revokedAt: string | null
  readonly expiredAt: string | null
  readonly endpointUpdateVariant: 'production' | 'test'
  readonly placement: string | null
  readonly platform: string
  readonly deviceIdentityCustody: string
  readonly generation: number
  readonly maximumUses: number
  readonly state: AuthorizationState
  readonly useCount: number
  readonly boundDeviceKeyFingerprint: string | null
}

interface PreauthorisationPage {
  readonly items: readonly Preauthorisation[]
  readonly nextAuthorizationId: string | null
}

interface MintResponse {
  readonly authorizations: readonly {
    readonly id: string
    readonly instanceId: string
    readonly capability: string
  }[]
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

const canonicalId = (value: unknown): value is string =>
  typeof value === 'string' &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(
    value,
  )

const nonempty = (value: unknown): value is string =>
  typeof value === 'string' && value.trim().length > 0

// A reusable enrolment token enrols up to this many devices (the protocol limit).
export const maximumReusableUses = 10000

export function parseMintResponse(value: unknown, count: number): MintResponse {
  if (
    !isRecord(value) ||
    !Array.isArray(value.authorizations) ||
    !Number.isInteger(count) ||
    count < 1 ||
    value.authorizations.length !== count ||
    !value.authorizations.every(
      (item: unknown) =>
        isRecord(item) &&
        canonicalId(item.id) &&
        canonicalId(item.instanceId) &&
        typeof item.capability === 'string' &&
        /^[A-Za-z0-9_-]{43}$/.test(item.capability),
    ) ||
    new Set(value.authorizations.map((item: { id: string }) => item.id))
      .size !== count
  )
    throw ConsoleAPIError.invalidResponse()
  return value as unknown as MintResponse
}

export function parsePreauthorisationPage(
  value: unknown,
): PreauthorisationPage {
  if (
    !isRecord(value) ||
    value.schemaVersion !== 1 ||
    !Array.isArray(value.items) ||
    value.items.length > 500 ||
    !Number.isInteger(value.total) ||
    (value.total as number) < value.items.length ||
    !(
      value.nextAuthorizationId === null ||
      canonicalId(value.nextAuthorizationId)
    ) ||
    !value.items.every(
      (item: unknown) =>
        isRecord(item) &&
        canonicalId(item.id) &&
        canonicalId(item.mintBatchId) &&
        canonicalId(item.targetGroupId) &&
        // The list returns the stored group name, which need not survive trim.
        typeof item.targetGroupName === 'string' &&
        item.targetGroupName.length > 0 &&
        Number.isInteger(item.batchSize) &&
        (item.batchSize as number) > 0 &&
        nonempty(item.createdAt) &&
        nonempty(item.expiresAt) &&
        ['active', 'reserved', 'consumed', 'revoked', 'expired'].includes(
          item.state as string,
        ) &&
        ['test', 'production'].includes(item.endpointUpdateVariant as string) &&
        nonempty(item.platform) &&
        nonempty(item.deviceIdentityCustody) &&
        Number.isInteger(item.generation) &&
        (item.generation as number) > 0 &&
        Number.isInteger(item.maximumUses) &&
        (item.maximumUses as number) >= 1 &&
        (item.maximumUses as number) <= maximumReusableUses &&
        Number.isInteger(item.useCount) &&
        (item.useCount as number) >= 0 &&
        (item.useCount as number) <= (item.maximumUses as number) &&
        (item.placement === null || typeof item.placement === 'string') &&
        (item.boundDeviceKeyFingerprint === null ||
          typeof item.boundDeviceKeyFingerprint === 'string') &&
        ['reservedAt', 'consumedAt', 'revokedAt', 'expiredAt'].every(
          (key) => item[key] === null || typeof item[key] === 'string',
        ),
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return value as unknown as PreauthorisationPage
}

export function parseRevokeResponse(
  value: unknown,
  requestedId: string,
): boolean {
  if (
    !isRecord(value) ||
    value.schemaVersion !== 1 ||
    !isRecord(value.authorization) ||
    value.authorization.id !== requestedId ||
    value.authorization.state !== 'revoked' ||
    !Number.isInteger(value.authorization.generation) ||
    (value.authorization.generation as number) < 1 ||
    !nonempty(value.authorization.revokedAt) ||
    !Number.isInteger(value.authorization.useCount) ||
    (value.authorization.useCount as number) < 0 ||
    typeof value.authorization.alreadyRevoked !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return value.authorization.alreadyRevoked
}

export function preauthorisationExpiryInstant(value: string): string | null {
  const date = new Date(value)
  return Number.isNaN(date.getTime())
    ? null
    : `${date.toISOString().slice(0, 19)}Z`
}

export const preauthorisationCSRF = readCSRFCookie

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const csrf = readCSRFCookie(document.cookie)
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  const headers = new Headers(init.headers)
  headers.set('X-CSRF-Token', csrf)
  headers.delete('Idempotency-Key')
  let response: Response
  try {
    response = await fetch(path, {
      ...init,
      credentials: 'same-origin',
      redirect: 'error',
      headers,
    })
  } catch (error) {
    const failure = ConsoleAPIError.fromTransportFailure(error)
    if (failure === null) throw error
    throw failure
  }
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (!response.headers.get('Content-Type')?.startsWith('application/json'))
    throw ConsoleAPIError.invalidResponse(response.headers.get('X-Request-ID'))
  try {
    return (await response.json()) as T
  } catch {
    throw ConsoleAPIError.invalidResponse(response.headers.get('X-Request-ID'))
  }
}

export { request as requestPreauthorisation }

export function preauthorisationListPath(query: {
  readonly state?: AuthorizationState
  readonly targetGroupId?: string
  readonly afterAuthorizationId?: string
}): string {
  const parameters = new URLSearchParams()
  if (query.state !== undefined) parameters.set('state', query.state)
  if (query.targetGroupId !== undefined)
    parameters.set('targetGroupId', query.targetGroupId)
  if (query.afterAuthorizationId !== undefined)
    parameters.set('afterAuthorizationId', query.afterAuthorizationId)
  const suffix = parameters.toString()
  return `/api/v1/device-enrollment/preauthorizations${suffix === '' ? '' : `?${suffix}`}`
}

function errorMessage(
  error: unknown,
  action: 'load' | 'mint' | 'revoke',
): string {
  if (!(error instanceof ConsoleAPIError) || error.cause.kind !== 'http-status')
    return action === 'load' && error instanceof ConsoleAPIError
      ? consoleAPIErrorMessage(error, 'read')
      : 'The request could not be completed. Retry manually when ready.'
  const { status, parameter } = error.cause
  if (status === 401) return 'Your session is no longer valid. Sign in again.'
  if (status === 400 && parameter !== null)
    return `${parameter} must be corrected. Nothing changed.`
  if (status === 403)
    return 'You need the enrolment approval capability or a recent sign-in. Retrying cannot succeed.'
  if (action === 'load') return consoleHTTPStatusMessage(status, 'read')
  if (status === 409 && action === 'revoke')
    return 'FAIL: cannot revoke this authorisation in its current state.'
  return 'The request could not be completed. Retry manually when ready.'
}

type AuthorisationGroupSelection = {
  readonly id: string
  readonly name?: string
}

export function AuthorisationGroupPicker({
  selected,
  onChange,
  disabled,
  error,
}: {
  readonly selected: string
  readonly onChange: (selection: AuthorisationGroupSelection) => void
  readonly disabled: boolean
  readonly error?: string
}) {
  const [request, setRequest] = useState<{ cursor: string | null }>({
    cursor: null,
  })
  const [groups, setGroups] = useState<readonly DeviceGroup[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'failed'>('loading')

  useEffect(() => {
    let current = true
    const { cursor } = request
    void createDeviceGroupsAPI()
      .list(cursor === null ? undefined : { cursor })
      .then((page) => {
        if (!current) return
        if (cursor !== null && page.nextCursor === cursor)
          throw new Error('The group list repeated a page cursor.')
        setGroups((previous) =>
          Array.from(
            new Map(
              [...previous, ...page.items].map((group) => [group.id, group]),
            ).values(),
          ),
        )
        setNextCursor(page.nextCursor)
        setState('ready')
      })
      .catch(() => {
        if (current) setState('failed')
      })
    return () => {
      current = false
    }
  }, [request])

  return (
    <div
      onKeyDown={(event) => {
        if (
          event.key === 'Enter' &&
          event.target instanceof HTMLInputElement &&
          event.target.type === 'search'
        )
          event.preventDefault()
      }}
    >
      {state === 'loading' ? <p role="status">Loading device groups…</p> : null}
      {state === 'failed' ? (
        <p role="status">
          Device groups could not be loaded. You can still enter a known
          identifier.
        </p>
      ) : null}
      {state === 'ready' && groups.length === 0 && nextCursor === null ? (
        <p>
          No device groups are available. A pre-authorisation needs a target
          group.{' '}
          <Link to={consoleHref('fleet-groups')}>Open device groups</Link>
        </p>
      ) : null}
      <EntityPicker
        label="Target group"
        entityKind="group"
        options={groups.map((group) => ({
          kind: 'group',
          identifier: group.id,
          name: group.name,
          memberCount: group.memberCount,
        }))}
        selectedIdentifiers={selected === '' ? [] : [selected]}
        onChange={([id = '']) =>
          onChange({ id, name: groups.find((group) => group.id === id)?.name })
        }
        validateIdentifier={validateUUIDIdentifier}
        selectionLimit={1}
        disabled={disabled}
      />
      {nextCursor === null && state !== 'failed' ? null : (
        <>
          {nextCursor === null ? null : (
            <p>Search checks the groups loaded so far.</p>
          )}
          <Button
            type="button"
            variant="outline"
            disabled={disabled || state === 'loading'}
            onClick={() => {
              setState('loading')
              setRequest({ cursor: nextCursor })
            }}
          >
            {state === 'failed' ? 'Retry loading groups' : 'Load more groups'}
          </Button>
        </>
      )}
      {error === undefined ? null : <p role="alert">{error}</p>}
    </div>
  )
}

export function PreauthorisationsPanel({
  active,
}: {
  readonly active: boolean
}) {
  const { deviceGroupScoped, hasCapability } = useCapabilities()
  const mayApprove = hasCapability('device.approve')
  const mayListGroups =
    mayApprove && !deviceGroupScoped && hasCapability('device-groups.read')
  const [page, setPage] = useState<PreauthorisationPage | null>(null)
  const [state, setState] = useState<AuthorizationState | ''>('')
  const [targetGroupId, setTargetGroupId] = useState('')
  const [filterGroup, setFilterGroup] = useState<AuthorisationGroupSelection>({
    id: '',
  })
  const [filterPickerOpen, setFilterPickerOpen] = useState<boolean | null>(null)
  const [filters, setFilters] = useState<{
    state?: AuthorizationState
    targetGroup?: AuthorisationGroupSelection
  }>({})
  const [count, setCount] = useState('1')
  const [maximumUses, setMaximumUses] = useState('1')
  const [createOpen, setCreateOpen] = useState(false)
  const [variant, setVariant] = useState<'production' | 'test'>('test')
  const [placement, setPlacement] = useState('')
  const [expiresAt, setExpiresAt] = useState('')
  const [capabilities, setCapabilities] = useState<
    MintResponse['authorizations']
  >([])
  const [mintOutcomeUncertain, setMintOutcomeUncertain] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [loadError, setLoadError] = useState<ConsoleAPIError | null>(null)
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const mutationPending = useRef(false)
  const listRequest = useRef(0)
  const listController = useRef<AbortController | null>(null)
  const [pendingRevoke, setPendingRevoke] = useState<
    readonly Preauthorisation[] | null
  >(null)
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set())
  const [selectedId, setSelectedId] = useState<string | null>(null)

  const load = useCallback(
    async (afterAuthorizationId?: string) => {
      const requestId = ++listRequest.current
      listController.current?.abort()
      const controller = new AbortController()
      listController.current = controller
      setLoading(true)
      setLoadError(null)
      try {
        const next = parsePreauthorisationPage(
          await request<unknown>(
            preauthorisationListPath({
              state: filters.state,
              targetGroupId: filters.targetGroup?.id,
              afterAuthorizationId,
            }),
            { signal: controller.signal },
          ),
        )
        if (requestId !== listRequest.current) return
        setPage((current) =>
          afterAuthorizationId === undefined
            ? next
            : {
                items: [...(current?.items ?? []), ...next.items],
                nextAuthorizationId: next.nextAuthorizationId,
              },
        )
      } catch (error) {
        if (requestId === listRequest.current)
          setLoadError(toConsoleAPIError(error))
      } finally {
        if (requestId === listRequest.current) setLoading(false)
        if (listController.current === controller) listController.current = null
      }
    },
    [filters],
  )
  const loadRef = useRef(load)
  useEffect(() => {
    loadRef.current = load
  }, [load])
  const invalidateListRequest = useCallback(() => {
    ++listRequest.current
  }, [])
  useEffect(() => {
    if (!active) return
    const timer = window.setTimeout(() => void load(), 0)
    return () => {
      window.clearTimeout(timer)
      invalidateListRequest()
      listController.current?.abort()
    }
  }, [active, load, invalidateListRequest])

  function beginMutation() {
    if (mutationPending.current) return false
    mutationPending.current = true
    setBusy(true)
    setMessage(null)
    return true
  }

  function endMutation() {
    mutationPending.current = false
    setBusy(false)
  }

  async function copyCapabilities(items: MintResponse['authorizations']) {
    try {
      await navigator.clipboard.writeText(
        items.map((item) => `${item.id} ${item.capability}`).join('\n'),
      )
    } catch {
      setMessage('Copy failed. Select and copy the displayed values manually.')
    }
  }

  const selected = page?.items.find((item) => item.id === selectedId)
  const checkedItems = (page?.items ?? []).filter(
    (item) => revocable(item) && checked.has(item.id),
  )

  function closeAuthorisations() {
    setCount('1')
    setMaximumUses('1')
    setVariant('test')
    setPlacement('')
    setExpiresAt('')
    setTargetGroupId('')
    setFieldErrors({})
    setCreateOpen(false)
  }
  async function mint(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!mayApprove || !beginMutation()) return
    setFieldErrors({})
    const expiry = preauthorisationExpiryInstant(expiresAt)
    if (expiry === null) {
      setFieldErrors({ expiresAt: 'Enter an expiry date and time.' })
      endMutation()
      return
    }
    try {
      const minted = parseMintResponse(
        await request<unknown>('/api/v1/device-enrollment/preauthorizations', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            count: Number(count),
            endpointUpdateVariant: variant,
            placement: placement === '' ? null : placement,
            targetGroupId,
            expiresAt: expiry,
            maximumUses: Number(maximumUses),
          }),
        }),
        Number(count),
      )
      setCapabilities(minted.authorizations)
      await loadRef.current()
    } catch (error) {
      if (
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response'
      ) {
        setMintOutcomeUncertain(true)
        setMessage(
          'Invalid mint response. The outcome is unknown. Check the authorisation list and audit before issuing again.',
        )
      } else if (
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'http-status' &&
        error.cause.status === 400 &&
        error.cause.parameter !== null &&
        [
          'count',
          'endpointUpdateVariant',
          'placement',
          'targetGroupId',
          'expiresAt',
          'maximumUses',
        ].includes(error.cause.parameter)
      ) {
        setFieldErrors({ [error.cause.parameter]: errorMessage(error, 'mint') })
      } else {
        setMessage(errorMessage(error, 'mint'))
      }
    } finally {
      endMutation()
    }
  }

  // Revoke the checked authorisations one at a time. One item keeps its own
  // outcome line; several report how many were revoked, name the ones that
  // were not, and give the first refusal. Refused items stay checked.
  async function revoke(items: readonly Preauthorisation[]) {
    if (items.length === 0 || !beginMutation()) return
    setPendingRevoke(null)
    const outcomes: {
      readonly id: string
      readonly kind: 'revoked' | 'already' | 'failed'
      readonly message: string
    }[] = []
    try {
      for (const item of items) {
        try {
          const result = await request<unknown>(
            `/api/v1/device-enrollment/preauthorizations/${encodeURIComponent(item.id)}/revoke`,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: '{}',
            },
          )
          const alreadyRevoked = parseRevokeResponse(result, item.id)
          outcomes.push({
            id: item.id,
            kind: alreadyRevoked ? 'already' : 'revoked',
            message: alreadyRevoked
              ? 'WARN: this authorisation was already revoked.'
              : 'Authorisation revoked.',
          })
        } catch (error) {
          outcomes.push({
            id: item.id,
            kind: 'failed',
            message: errorMessage(error, 'revoke'),
          })
        }
      }
      if (outcomes.length === 1) setMessage(outcomes[0]!.message)
      else {
        const revoked = outcomes.filter((o) => o.kind === 'revoked').length
        const already = outcomes.filter((o) => o.kind === 'already').length
        const failed = outcomes.filter((o) => o.kind === 'failed')
        setMessage(
          `${revoked} of ${outcomes.length} authorisations revoked.` +
            (failed.length === 0
              ? ''
              : ` Not revoked: ${failed.map((o) => o.id).join(', ')}. ${failed[0]!.message}`) +
            (already === 0
              ? ''
              : ` ${already} ${already === 1 ? 'was' : 'were'} already revoked.`),
        )
      }
      const done = new Set(
        outcomes.filter((o) => o.kind !== 'failed').map((o) => o.id),
      )
      setChecked(
        (current) => new Set([...current].filter((id) => !done.has(id))),
      )
      await loadRef.current()
    } finally {
      endMutation()
    }
  }

  return (
    <div className="flex min-w-0 flex-col gap-4" data-access-section="">
      <div className="console-list-page__toolbar">
        <div className="console-list-page__filters">
          <form
            className="min-w-0 [&_.ui-machine-value]:[overflow-wrap:anywhere]"
            aria-label="Authorisation filters"
            onSubmit={(event) => {
              event.preventDefault()
              ++listRequest.current
              setPage(null)
              setFilters({
                state: state || undefined,
                targetGroup: filterGroup.id === '' ? undefined : filterGroup,
              })
            }}
          >
            <FilterBar
              label="Authorisation list controls"
              activeFilters={[
                ...(filters.state === undefined
                  ? []
                  : [{ key: 'state', label: `State: ${filters.state}` }]),
                ...(filters.targetGroup === undefined
                  ? []
                  : [
                      {
                        key: 'targetGroupId',
                        label:
                          mayListGroups && filters.targetGroup.name
                            ? `Target group: ${filters.targetGroup.name}`
                            : `Target group ID: ${filters.targetGroup.id}`,
                      },
                    ]),
              ]}
            >
              <AccessField id="authorisation-state" label="State">
                <NativeSelect
                  value={state}
                  onChange={(event) =>
                    setState(event.target.value as AuthorizationState | '')
                  }
                >
                  <NativeSelectOption value="">All states</NativeSelectOption>
                  <NativeSelectOption value="active">Active</NativeSelectOption>
                  <NativeSelectOption value="reserved">
                    Reserved
                  </NativeSelectOption>
                  <NativeSelectOption value="consumed">
                    Consumed
                  </NativeSelectOption>
                  <NativeSelectOption value="revoked">
                    Revoked
                  </NativeSelectOption>
                  <NativeSelectOption value="expired">
                    Expired
                  </NativeSelectOption>
                </NativeSelect>
              </AccessField>
              {mayListGroups ? (
                <div className="grid min-w-0 gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    aria-expanded={filterPickerOpen === true}
                    onClick={() => setFilterPickerOpen((open) => !open)}
                  >
                    {filterPickerOpen
                      ? 'Hide target group picker'
                      : 'Find target group'}
                  </Button>
                  {filterPickerOpen || filterGroup.id === '' ? null : (
                    <span className="ui-machine-value">
                      {filterGroup.name || filterGroup.id}
                    </span>
                  )}
                  {active && filterPickerOpen !== null ? (
                    <div hidden={!filterPickerOpen}>
                      <AuthorisationGroupPicker
                        selected={filterGroup.id}
                        onChange={setFilterGroup}
                        disabled={false}
                      />
                    </div>
                  ) : null}
                </div>
              ) : (
                <AccessField
                  id="authorisation-target-group"
                  label="Target group ID"
                >
                  <Input
                    value={filterGroup.id}
                    onChange={(event) =>
                      setFilterGroup({ id: event.target.value })
                    }
                  />
                </AccessField>
              )}
              <Button type="submit" variant="secondary">
                Apply filters
              </Button>
            </FilterBar>
          </form>
        </div>
        {mayApprove ? (
          <div className="console-list-page__actions">
            <Button onClick={() => setCreateOpen(true)}>
              New authorisations
            </Button>
          </div>
        ) : null}
      </div>
      <CreateDrawer
        open={createOpen}
        title="New authorisations"
        dirty={
          capabilities.length === 0 &&
          (count !== '1' ||
            maximumUses !== '1' ||
            variant !== 'test' ||
            placement !== '' ||
            expiresAt !== '' ||
            targetGroupId !== '')
        }
        busy={busy}
        onClose={() => {
          if (capabilities.length > 0) return
          closeAuthorisations()
        }}
      >
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => void mint(event)}
        >
          <p>
            This form issues Mac tokens. For a Linux machine, choose Linux on
            the Add a device page.
          </p>
          <AccessField
            error={fieldErrors.count}
            id="authorisation-count"
            label="Batch count"
          >
            <Input
              id="authorisation-count"
              inputMode="numeric"
              value={count}
              onChange={(event) => setCount(event.target.value)}
            />
          </AccessField>
          <AccessField
            error={fieldErrors.maximumUses}
            id="authorisation-uses"
            label="Devices per authorisation"
          >
            <Input
              id="authorisation-uses"
              inputMode="numeric"
              value={maximumUses}
              onChange={(event) => setMaximumUses(event.target.value)}
            />
          </AccessField>
          <p className="m-0 text-md text-ink-soft">
            Each authorisation is an enrolment token. With 1 it enrols one Mac
            and lasts up to a day. A higher number suits a deployment tool or
            managed profile: each Mac enrols once, up to that number, until it
            expires (up to a year) or you revoke it. Give either kind to the
            agent the same way, in its managed profile or provisioning file.
          </p>
          <AccessField
            error={fieldErrors.endpointUpdateVariant}
            id="authorisation-variant"
            label="Device update variant"
          >
            <NativeSelect
              id="authorisation-variant"
              value={variant}
              onChange={(event) =>
                setVariant(event.target.value as 'production' | 'test')
              }
            >
              <NativeSelectOption value="production">
                Production
              </NativeSelectOption>
              <NativeSelectOption value="test">Test</NativeSelectOption>
            </NativeSelect>
          </AccessField>
          {mayListGroups ? (
            active && createOpen && capabilities.length === 0 ? (
              <AuthorisationGroupPicker
                selected={targetGroupId}
                onChange={({ id }) => setTargetGroupId(id)}
                disabled={busy || mintOutcomeUncertain}
                error={fieldErrors.targetGroupId}
              />
            ) : null
          ) : (
            <AccessField
              error={fieldErrors.targetGroupId}
              id="authorisation-group"
              label="Target group ID"
            >
              <Input
                id="authorisation-group"
                value={targetGroupId}
                onChange={(event) => setTargetGroupId(event.target.value)}
              />
            </AccessField>
          )}
          <AccessField
            error={fieldErrors.placement}
            id="authorisation-placement"
            label="Placement (optional)"
          >
            <Input
              id="authorisation-placement"
              value={placement}
              onChange={(event) => setPlacement(event.target.value)}
            />
          </AccessField>
          <AccessField
            error={fieldErrors.expiresAt}
            id="authorisation-expires"
            label="Expires at"
          >
            <Input
              id="authorisation-expires"
              type="datetime-local"
              value={expiresAt}
              onChange={(event) => setExpiresAt(event.target.value)}
            />
          </AccessField>
          <div className={accessActionsClassName}>
            <Button
              type="submit"
              disabled={busy || capabilities.length > 0 || mintOutcomeUncertain}
            >
              Issue authorisations
            </Button>
          </div>
        </form>
        {message === null ? null : <AuthorisationMessage message={message} />}
        {capabilities.length > 0 ? (
          <section
            aria-label="Minted capabilities"
            className="flex flex-col gap-3 border border-strong bg-raised p-4"
          >
            <p className="m-0 text-md text-ink-soft">
              This capability is shown once and cannot be retrieved again.
              Closing clears it from this page.
            </p>
            <div className={accessActionsClassName}>
              <Button
                variant="secondary"
                onClick={() => void copyCapabilities(capabilities)}
              >
                Copy all
              </Button>
            </div>
            {capabilities.map((item) => (
              <p
                className="m-0 flex flex-wrap items-center gap-2 font-mono text-sm [overflow-wrap:anywhere] text-ink"
                key={item.id}
              >
                <code>{item.id}</code> <code>{item.capability}</code>{' '}
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void copyCapabilities([item])}
                >
                  Copy
                </Button>
                <span>
                  Instance ID: <code>{item.instanceId}</code>
                </span>
              </p>
            ))}
            <div className={accessActionsClassName}>
              <Button
                variant="outline"
                onClick={() => {
                  closeAuthorisations()
                  setCapabilities([])
                  void loadRef.current()
                }}
              >
                Close
              </Button>
            </div>
          </section>
        ) : null}
      </CreateDrawer>
      {message === null || createOpen ? null : (
        <AuthorisationMessage message={message} />
      )}
      {loadError === null ? null : (
        <p className="m-0 text-sm text-ink" role="alert">
          {errorMessage(loadError, 'load')}{' '}
          {consoleAPIErrorRetryable(loadError) ? (
            <Button
              size="sm"
              variant="outline"
              onClick={() => void loadRef.current()}
            >
              Try again
            </Button>
          ) : null}
        </p>
      )}
      {page === null ? (
        <p className={accessCopyClassName}>
          {loadError === null
            ? 'Loading authorisations…'
            : 'Authorisations could not be loaded.'}
        </p>
      ) : (
        <>
          <BulkBar
            label="Authorisation actions"
            selected={checkedItems.length}
            noun={{ one: 'authorisation', many: 'authorisations' }}
            onClear={() => setChecked(new Set())}
          >
            <Button
              size="sm"
              variant="destructive"
              disabled={busy || checkedItems.length === 0}
              onClick={() => setPendingRevoke(checkedItems)}
            >
              Revoke
            </Button>
          </BulkBar>
          <Table
            caption="Authorisations, newest first"
            layout="cards"
            rows={page.items}
            rowKey={(item) => item.id}
            columns={[
              {
                key: 'boundDeviceKeyFingerprint',
                header: 'Select',
                render: (item) =>
                  revocable(item) ? (
                    <input
                      type="checkbox"
                      aria-label={`Select authorisation ${item.id}`}
                      checked={checked.has(item.id)}
                      disabled={busy}
                      onChange={(event) =>
                        setChecked((current) =>
                          toggledSelection(
                            current,
                            item.id,
                            event.target.checked,
                          ),
                        )
                      }
                    />
                  ) : null,
              },
              {
                key: 'id',
                header: 'ID',
                render: (item) => <code>{item.id}</code>,
              },
              {
                key: 'targetGroupName',
                header: 'Target group',
                primary: true,
                render: (item) => item.targetGroupName,
              },
              {
                key: 'platform',
                header: 'Platform',
                render: (item) =>
                  item.platform === 'linux' ? 'Linux' : item.platform,
              },
              {
                key: 'batchSize',
                header: 'Batch size',
                render: (item) => item.batchSize,
              },
              {
                key: 'state',
                header: 'State',
                render: (item) => (
                  <AccessStatus {...authorisationStatus(item.state)} />
                ),
              },
              {
                key: 'expiresAt',
                header: 'Expires',
                render: (item) => (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: item.expiresAt }}
                  />
                ),
              },
              {
                key: 'mintBatchId',
                header: 'Mint batch ID',
                render: (item) => <code>{item.mintBatchId}</code>,
              },
              {
                key: 'useCount',
                header: 'Actions',
                render: (item) => (
                  <div className={accessActionsClassName}>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setSelectedId(item.id)}
                    >
                      Inspect
                    </Button>
                  </div>
                ),
              },
            ]}
          />
          {selected === undefined ? null : (
            <section
              aria-label="Authorisation details"
              className="flex min-w-0 flex-col gap-4 border border-border bg-raised p-4"
            >
              <header className="flex flex-wrap items-start justify-between gap-3">
                <h3 className="m-0 min-w-0 text-lg font-semibold [overflow-wrap:anywhere] text-ink">
                  Authorisation {selected.id}
                </h3>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setSelectedId(null)}
                >
                  Close details
                </Button>
              </header>
              <AccessDetails
                rows={[
                  ['State', selected.state],
                  ['Created', selected.createdAt],
                  ['Reserved', selected.reservedAt ?? 'Not reserved'],
                  ['Consumed', selected.consumedAt ?? 'Not consumed'],
                  ['Revoked', selected.revokedAt ?? 'Not revoked'],
                  ['Expired', selected.expiredAt ?? 'Not expired'],
                  ['Expiry', selected.expiresAt],
                  [
                    'Bound key',
                    selected.boundDeviceKeyFingerprint ?? 'Not bound',
                  ],
                  [
                    'Mint batch ID',
                    <code key="batch">{selected.mintBatchId}</code>,
                  ],
                  ['Batch size', selected.batchSize],
                  [
                    'Target group',
                    `${selected.targetGroupName} (${selected.targetGroupId})`,
                  ],
                  ['Placement', selected.placement ?? 'None'],
                  ['Platform', selected.platform],
                  ['Device identity custody', selected.deviceIdentityCustody],
                  ['Update variant', selected.endpointUpdateVariant],
                  ['Generation', selected.generation],
                  ['Uses', `${selected.useCount} of ${selected.maximumUses}`],
                ]}
              />
            </section>
          )}
          {page.nextAuthorizationId === null ? null : (
            <div className={accessActionsClassName}>
              <Button
                variant="secondary"
                disabled={loading}
                onClick={() => void load(page.nextAuthorizationId ?? undefined)}
              >
                Load more
              </Button>
            </div>
          )}
        </>
      )}
      <ConfirmWithBlastRadius
        open={pendingRevoke !== null}
        title={
          (pendingRevoke?.length ?? 0) > 1
            ? `Revoke ${pendingRevoke!.length} authorisations`
            : 'Revoke authorisation'
        }
        actionLabel="Revoke"
        object={{
          kind: 'Authorisation',
          name: (pendingRevoke ?? []).map((item) => item.id).join(', '),
        }}
        blastRadius={
          (pendingRevoke?.length ?? 0) > 1
            ? `These ${pendingRevoke!.length} capabilities cannot be used for a new enrolment.`
            : 'The capability cannot be used for a new enrolment.'
        }
        impact={{
          kind: 'irreversible',
          description: 'The authorisation is revoked.',
          notUndone: 'Existing audit history remains.',
        }}
        onCancel={() => setPendingRevoke(null)}
        onConfirm={() => {
          if (pendingRevoke !== null) void revoke(pendingRevoke)
        }}
      />
    </div>
  )
}

// Consumed and expired authorisations cannot be revoked, so they are never
// selectable.
function revocable(item: Preauthorisation): boolean {
  return item.state !== 'consumed' && item.state !== 'expired'
}

// The capability-free outcome line. An already-revoked result keeps its
// persistent WARN as the published status word; every other outcome is the
// server-derived sentence on its own.
function AuthorisationMessage({ message }: { readonly message: string }) {
  return (
    <p className="m-0 text-sm text-ink" role="alert">
      {message.startsWith('WARN:') ? (
        <>
          <StatusWord status="warn" /> {message.slice(6)}
        </>
      ) : (
        message
      )}
    </p>
  )
}
