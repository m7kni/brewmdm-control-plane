import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  useCapabilities,
  type ConsoleCapability,
} from '../../auth/CapabilityContext'
import { Button, Input, NativeSelect, NativeSelectOption } from '@m7kni/ui'
import {
  ConfirmWithBlastRadius,
  DataEmptyState,
  ErrorState,
  FactList,
  FilterBar,
  PermissionState,
  QueryBoundary,
  Table,
  Timestamp,
  type TableSort,
} from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import { CreateDrawer } from '../../components/create-drawer'
import {
  AccessField,
  AccessStatus,
  accessActionsClassName,
  apiTokenStatus,
} from '../access/access-presentation'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import type { AssignmentScope } from '../../auth-client'
import type { DeviceGroup } from '../fleet/device-groups-api'
import {
  fleetScope,
  loadAllDeviceGroups,
  ScopeFields,
} from '../access/DeviceGroupScopeDialog'
import { actionProblem, tokenActions } from './selected-actions'
import {
  createAPITokenApiClient,
  type APIToken,
  type APITokenPreauthorizationGrant,
  type APITokenScope,
  type EndpointUpdateVariant,
  type IssuedAPIToken,
  type ReadAPITokenScope,
  type TokenAction,
  type TokenTerms,
} from './api-tokens-api'

const api = createAPITokenApiClient()
const fleetConfigScopes = [
  'fleet-config:export',
  'fleet-config:plan',
  'fleet-config:apply',
] as const
const readScopeOptions: readonly (readonly [
  ReadAPITokenScope,
  ConsoleCapability,
])[] = [
  ['fleet:read', 'fleet.read'],
  ['vulnerabilities:read', 'vulnerabilities.read'],
  ['policy:read', 'policy.read'],
]
type TokenMode = 'agent' | 'selected' | 'fleet-config' | 'read'
const tokenPurpose: Readonly<Record<TokenMode, string>> = {
  agent:
    'Runs agent operations with your current access and the extra permissions you select.',
  selected: 'Allows the chosen agent actions within the device scope below.',
  'fleet-config':
    'Exports, plans or applies fleet configuration through the scopes you select.',
  read: 'Reads the selected resources. Suitable for reporting and inventory integrations.',
}

type TokenReceipt = IssuedAPIToken & {
  readonly previous?: { readonly token: APIToken; readonly expiresAt: string }
}
const expiryPresets = [30, 60, 90] as const
const maximumExpiryDays = expiryPresets[2]

/** A UTC datetime-local value, rounded down so the maximum stays within the cap. */
export function tokenExpiryPreset(days: number, now = Date.now()): string {
  return new Date(now + days * 86_400_000).toISOString().slice(0, 16)
}

export function APITokenExpiryField({
  value,
  openedAt,
  onChange,
  disabled,
}: {
  readonly value: string
  /** Presets count from here, so choosing the opening value again changes nothing. */
  readonly openedAt: number
  readonly onChange: (value: string) => void
  readonly disabled: boolean
}) {
  return (
    <div className="flex flex-col gap-2">
      <AccessField id="api-token-expires-at" label="Expires at">
        <Input
          type="datetime-local"
          value={value}
          max={tokenExpiryPreset(maximumExpiryDays)}
          onChange={(event) => onChange(event.target.value)}
          disabled={disabled}
          required
        />
      </AccessField>
      <p className="m-0 text-sm text-ink-soft">
        Times are in UTC. Tokens can last up to {maximumExpiryDays} days.
      </p>
      <div className={accessActionsClassName}>
        {expiryPresets.map((days) => (
          <Button
            key={days}
            type="button"
            disabled={disabled}
            onClick={() => onChange(tokenExpiryPreset(days, openedAt))}
          >
            {days} days
          </Button>
        ))}
      </div>
    </div>
  )
}

type Permission = APITokenScope | TokenAction
const scopeLabels: Readonly<Record<Permission, string>> = {
  'scripts:read': 'Read approved scripts and own results',
  'scripts:run': 'Run approved scripts',
  'packages:read': 'Read approved packages and status',
  'packages:install': 'Install approved packages',
  'fleet:read': 'Read fleet inventory',
  'vulnerabilities:read': 'Read vulnerabilities',
  'policy:read': 'Read effective policy',
  'fleet-config:export': 'Export fleet configuration',
  'fleet-config:plan': 'Plan fleet configuration changes',
  'fleet-config:apply': 'Apply fleet configuration changes',
  'agent:operations': 'Agent credential',
  'agent:enrolment-profiles': 'Issue MDM enrolment profiles',
  'agent:device-secrets': 'Device secrets',
  'agent:enrolment-preauthorizations': 'Issue single-use enrolment tokens',
}

function ScopeLabel({ scope }: { readonly scope: Permission }) {
  return (
    <span>
      {scopeLabels[scope] ?? 'Unknown permission'}
      <code className="block font-mono text-xs text-ink-muted">{scope}</code>
    </span>
  )
}

type GroupNames = ReadonlyMap<string, string>

function Permissions({
  terms,
  groupNames,
}: {
  readonly terms: TokenTerms
  readonly groupNames?: GroupNames
}) {
  return (
    <div className="flex flex-col gap-1">
      {(terms.actions ?? terms.scopes ?? []).map((scope) => (
        <ScopeLabel key={scope} scope={scope} />
      ))}
      {terms.scope && (
        <span>
          {terms.scope.kind === 'fleet'
            ? 'All devices (fleet-wide)'
            : terms.scope.deviceGroupIds.length === 0
              ? 'No devices'
              : `Device groups: ${terms.scope.deviceGroupIds.map((id) => groupNames?.get(id) ?? id).join(', ')}`}
        </span>
      )}
    </div>
  )
}

function TokenAudit() {
  const { hasCapability } = useCapabilities()
  const groupNames = namesByGroup(
    useTokenDeviceGroups(hasCapability('device-groups.read')),
  )
  const [search, setSearch] = useState('')
  const [operation, setOperation] = useState('')
  const { state, reload } = useConsoleQuery({
    key: 'api-token-audit-events',
    load: () => api.audit(),
    missing: 'Recent API token audit events',
  })
  const observed =
    state.status === 'ready' || state.status === 'partial' ? state.data : []
  const operations = [...new Set(observed.map((event) => event.operation))]
  if (operation !== '' && !operations.includes(operation))
    operations.push(operation)
  const needle = search.trim().toLowerCase()
  const shown = observed.filter(
    (event) =>
      (operation === '' || event.operation === operation) &&
      [
        event.subjectTokenId,
        event.actorUserId,
        event.actorTokenId,
        event.actorKind,
        event.operation,
        event.requestOperation,
        ...(event.actions ?? event.scopes ?? []),
      ].some((value) => value?.toLowerCase().includes(needle)),
  )

  return (
    <QueryBoundary
      state={state}
      subject="API token audit events"
      capability="access.mutate"
      onRetry={reload}
      empty={{
        when: (events) => events.length === 0,
        view: <p>No recent API token events.</p>,
      }}
    >
      {() => (
        <>
          <p>
            Actions are recorded at the time of each event. Device groups and
            expiry reflect the token now.
          </p>
          <FilterBar label="API token activity filters">
            <AccessField id="token-audit-search" label="Search token activity">
              <Input
                type="search"
                value={search}
                onChange={(event) => setSearch(event.currentTarget.value)}
              />
            </AccessField>
            <AccessField id="token-audit-event" label="Event">
              <NativeSelect
                value={operation}
                onChange={(event) => setOperation(event.currentTarget.value)}
              >
                <NativeSelectOption value="">All events</NativeSelectOption>
                {operations.map((value) => (
                  <NativeSelectOption key={value} value={value}>
                    {value}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </AccessField>
          </FilterBar>
          <Table
            caption="Recent API token audit events"
            rows={shown}
            empty="No token activity matches these filters."
            rowKey={(event) => event.id}
            layout="cards"
            columns={[
              {
                key: 'operation',
                header: 'Event',
                primary: true,
                render: (event) => (
                  <>
                    {event.operation} {event.requestOperation}
                    <br />
                    <Timestamp
                      value={{ kind: 'rfc3339', value: event.occurredAt }}
                    />
                  </>
                ),
              },
              {
                key: 'actorKind',
                header: 'Actor',
                render: (event) => (
                  <>
                    {event.actorKind} {event.actorUserId} {event.actorTokenId}
                  </>
                ),
              },
              {
                key: 'subjectTokenId',
                header: 'Token ID',
                render: (event) => event.subjectTokenId,
              },
              {
                key: 'actions',
                header: 'Actions and scope',
                render: (event) => (
                  <Permissions terms={event} groupNames={groupNames} />
                ),
              },
              {
                key: 'expiresAt',
                header: 'Expires',
                render: (event) => (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: event.expiresAt }}
                  />
                ),
              },
            ]}
          />
        </>
      )}
    </QueryBoundary>
  )
}

const tokenExamples = {
  'fleet:read': ['GET', '/api/v1/devices'],
  'vulnerabilities:read': ['GET', '/api/v1/vulnerabilities/packages'],
  'policy:read': ['GET', '/api/v1/devices/<DEVICE_ID>/effective-policy'],
  'fleet-config:export': ['POST', '/api/v1/fleet-config/export'],
  'fleet-config:plan': ['POST', '/api/v1/fleet-config/plan'],
  'fleet-config:apply': ['POST', '/api/v1/fleet-config/apply'],
  'agent:operations': ['GET', '/api/v1/devices'],
} as const

/** An example using a scope that was actually issued, without the bearer value. */
export function tokenExample(
  scopes: readonly Permission[],
  origin: string,
): string {
  for (const [scope, [method, path]] of Object.entries(tokenExamples)) {
    if (!scopes.some((granted) => granted === scope)) continue
    const headers = `${method} ${origin}${path}\nAuthorization: Bearer <API_TOKEN>`
    if (method === 'GET') return headers
    return (
      headers +
      '\nContent-Type: application/json' +
      (scope === 'fleet-config:apply'
        ? '\nIdempotency-Key: <NEW_UNIQUE_KEY>'
        : '') +
      '\n\n<JSON_REQUEST_BODY>'
    )
  }
  return ''
}

export function APITokenReceipt({
  issued,
  groupNames,
  origin,
  onDone,
  onRevoke,
}: {
  readonly issued: TokenReceipt
  readonly groupNames?: GroupNames
  readonly origin: string
  readonly onDone: () => void
  readonly onRevoke: (token: APIToken) => void
}) {
  const example = tokenExample(
    issued.token.actions ?? issued.token.scopes ?? [],
    origin,
  )
  const previous = issued.previous
  return (
    <section className="flex flex-col gap-2" aria-label="Issued API token">
      <p className="m-0 text-md text-ink-soft">
        Copy this token now. It will not be shown again.
      </p>
      <code className="font-mono text-sm [overflow-wrap:anywhere] text-ink">
        {issued.secret}
      </code>
      {issued.token.actions && (
        <>
          <Permissions terms={issued.token} groupNames={groupNames} />
          <p>
            Expires{' '}
            <Timestamp
              value={{ kind: 'rfc3339', value: issued.token.expiresAt }}
            />
          </p>
        </>
      )}
      <p className="m-0">
        API base address: <code>{origin}</code>
      </p>
      {example && (
        <>
          <p className="m-0">
            Example request. Replace the placeholders with your own values.
          </p>
          <pre className="overflow-x-auto">
            <code>{example}</code>
          </pre>
        </>
      )}
      {previous && (
        <p className="m-0">
          The old token expires{' '}
          <Timestamp value={{ kind: 'rfc3339', value: previous.expiresAt }} />{' '}
          unless you revoke it sooner.
        </p>
      )}
      <div className={accessActionsClassName}>
        <Button onClick={onDone}>I copied it</Button>
        {previous && (
          <Button
            variant="destructive"
            onClick={() => onRevoke(previous.token)}
          >
            I copied it - revoke old token
          </Button>
        )}
      </div>
    </section>
  )
}

const message = (reason: unknown) =>
  reason instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(reason)
    : 'API token request failed.'

/** Active tokens first-class; revoked rows stay as a record unless hidden. */
export function visibleAPITokens(
  tokens: readonly APIToken[],
  showRevoked: boolean,
): readonly APIToken[] {
  return showRevoked ? tokens : tokens.filter((t) => t.revokedAt === null)
}

/**
 * Search over what a row shows: the name, each scope's plain label and its
 * scope key. An empty query keeps every token.
 */
export function filterAPITokens(
  tokens: readonly APIToken[],
  query: string,
): readonly APIToken[] {
  const needle = query.trim().toLowerCase()
  if (needle === '') return tokens
  return tokens.filter(
    (token) =>
      token.name.toLowerCase().includes(needle) ||
      (token.actions ?? token.scopes ?? []).some(
        (scope) =>
          scope.toLowerCase().includes(needle) ||
          (scopeLabels[scope] ?? '').toLowerCase().includes(needle),
      ),
  )
}

type TokenSortKey = 'name' | 'expiresAt' | 'lastUsedAt' | 'revokedAt'

/** Orders rows for the sortable columns; an empty instant (never used, not revoked) sorts first ascending. */
export function sortAPITokens(
  tokens: readonly APIToken[],
  sort: TableSort<TokenSortKey>,
): readonly APIToken[] {
  const instant = (value: string | null): number | null =>
    value === null ? null : Date.parse(value)
  const direction = sort.direction === 'ascending' ? 1 : -1
  const compare = (left: APIToken, right: APIToken): number => {
    if (sort.key === 'name')
      return left.name
        .toLowerCase()
        .localeCompare(right.name.toLowerCase(), undefined, { numeric: true })
    const l = instant(left[sort.key])
    const r = instant(right[sort.key])
    // No instant (never used, not revoked) sorts before every instant.
    if (l === null || r === null) return l === r ? 0 : l === null ? -1 : 1
    return l - r
  }
  return [...tokens].sort((left, right) => direction * compare(left, right))
}

/** The issuer’s full grant, with separate opt-ins for the named permissions. */
export function agentCredentialScopes(
  enrolmentProfiles: boolean,
  deviceSecrets = false,
  enrolmentPreauthorizations = false,
): readonly APITokenScope[] {
  const scopes: APITokenScope[] = ['agent:operations']
  if (enrolmentProfiles) scopes.push('agent:enrolment-profiles')
  if (deviceSecrets) scopes.push('agent:device-secrets')
  if (enrolmentPreauthorizations)
    scopes.push('agent:enrolment-preauthorizations')
  return scopes
}

export type PreauthorizationGrantDraft = {
  readonly targetGroupId: string
  readonly endpointUpdateVariant: EndpointUpdateVariant
  readonly placement: string
  readonly maximumLifetimeSeconds: string
}

export const defaultPreauthorizationGrantDraft: PreauthorizationGrantDraft = {
  targetGroupId: '',
  endpointUpdateVariant: 'production',
  placement: '',
  maximumLifetimeSeconds: '3600',
}

export function buildPreauthorizationGrant(
  draft: PreauthorizationGrantDraft,
): APITokenPreauthorizationGrant | null {
  const targetGroupId = draft.targetGroupId.trim()
  if (targetGroupId === '') return null
  const seconds = Number(draft.maximumLifetimeSeconds.trim())
  if (!Number.isInteger(seconds) || seconds < 60 || seconds > 86400) return null
  const placement = draft.placement.trim()
  return {
    targetGroupId,
    endpointUpdateVariant: draft.endpointUpdateVariant,
    placement: placement === '' ? null : placement,
    maximumLifetimeSeconds: seconds,
  }
}

function TokenRevoker({ token }: { readonly token: APIToken }) {
  if (!token.revokedByUserId) return 'Revoked by a directory credential'
  return (
    <span title={token.revokedByUserId}>
      by {token.revokedByName || 'a person (name unavailable)'}
    </span>
  )
}

/** Confirmation before a token stops working; it cannot be undone. */
export function RevokeAPITokenConfirmation({
  token,
  busy,
  onCancel,
  onConfirm,
}: {
  readonly token: APIToken | null
  readonly busy: boolean
  readonly onCancel: () => void
  readonly onConfirm: () => void
}) {
  return (
    <ConfirmWithBlastRadius
      open={token !== null}
      title="Revoke API token"
      actionLabel="Revoke"
      object={{ kind: 'API token', name: token?.name ?? '' }}
      blastRadius={
        token?.scopes?.includes('agent:operations')
          ? 'This agent credential and the mirror materialiser credentials it issued stop working immediately. Revoke separate API tokens and agent credentials individually. Self-service offers made by this credential stay live, so find and withdraw any you want to end.'
          : 'Anything using this token is refused from now on.'
      }
      impact={{
        kind: 'irreversible',
        description: 'The token stops working immediately.',
        notUndone:
          'A revoked token cannot be re-enabled. Mint a new token instead.',
      }}
      busy={busy}
      onCancel={onCancel}
      onConfirm={onConfirm}
    />
  )
}

/** Off by default: lets a new agent credential issue enrolment profiles. */
export function AgentEnrolmentProfilesChoice({
  checked,
  disabled,
  onChange,
}: {
  readonly checked: boolean
  readonly disabled: boolean
  readonly onChange: (checked: boolean) => void
}) {
  return (
    <div className="flex flex-col gap-1">
      <label className="flex items-center gap-2 text-sm text-ink">
        <input
          className="size-4 accent-[var(--color-bg-accent)]"
          type="checkbox"
          checked={checked}
          disabled={disabled}
          onChange={(event) => onChange(event.target.checked)}
        />
        <ScopeLabel scope="agent:enrolment-profiles" />
      </label>
      <p className="m-0 text-sm text-ink-soft">
        Anyone holding this credential can enrol a device into your fleet.
        Profiles stay single use and expire as they do for a person. Revoke the
        credential to withdraw this and any profile it issued that no device has
        used.
      </p>
    </div>
  )
}

/** Off by default: lets a new agent credential mint bounded single-use enrolment tokens. */
export function AgentPreauthorisationsChoice({
  checked,
  disabled,
  draft,
  groups,
  onCheckedChange,
  onDraftChange,
}: {
  readonly checked: boolean
  readonly disabled: boolean
  readonly draft: PreauthorizationGrantDraft
  readonly groups: readonly DeviceGroup[]
  readonly onCheckedChange: (checked: boolean) => void
  readonly onDraftChange: (draft: PreauthorizationGrantDraft) => void
}) {
  return (
    <div className="flex flex-col gap-2">
      <label className="flex items-center gap-2 text-sm text-ink">
        <input
          className="size-4 accent-[var(--color-bg-accent)]"
          type="checkbox"
          checked={checked}
          disabled={disabled}
          onChange={(event) => onCheckedChange(event.target.checked)}
        />
        <ScopeLabel scope="agent:enrolment-preauthorizations" />
      </label>
      <p className="m-0 text-sm text-ink-soft">
        Anyone holding this credential can mint one single-use enrolment token
        at a time within the bounds below. Bounds are fixed at issue; revoke the
        credential to withdraw it and any unconsumed token it issued.
      </p>
      {checked && (
        <div className="flex flex-col gap-3 border border-border p-3">
          <AccessField id="api-token-preauth-group" label="Target device group">
            {groups.length > 0 ? (
              <NativeSelect
                value={draft.targetGroupId}
                disabled={disabled}
                required
                onChange={(event) =>
                  onDraftChange({
                    ...draft,
                    targetGroupId: event.target.value,
                  })
                }
              >
                <NativeSelectOption value="">
                  Select a device group
                </NativeSelectOption>
                {groups.map((group) => (
                  <NativeSelectOption key={group.id} value={group.id}>
                    {group.name}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            ) : (
              <Input
                value={draft.targetGroupId}
                placeholder="Device group UUID"
                disabled={disabled}
                required
                onChange={(event) =>
                  onDraftChange({
                    ...draft,
                    targetGroupId: event.target.value,
                  })
                }
              />
            )}
          </AccessField>
          <AccessField
            id="api-token-preauth-variant"
            label="Device update variant"
          >
            <NativeSelect
              value={draft.endpointUpdateVariant}
              disabled={disabled}
              onChange={(event) =>
                onDraftChange({
                  ...draft,
                  endpointUpdateVariant:
                    event.target.value === 'test' ? 'test' : 'production',
                })
              }
            >
              <NativeSelectOption value="production">
                production
              </NativeSelectOption>
              <NativeSelectOption value="test">test</NativeSelectOption>
            </NativeSelect>
          </AccessField>
          <AccessField
            id="api-token-preauth-placement"
            label="Placement (optional)"
          >
            <Input
              value={draft.placement}
              disabled={disabled}
              maxLength={256}
              onChange={(event) =>
                onDraftChange({ ...draft, placement: event.target.value })
              }
            />
          </AccessField>
          <AccessField
            id="api-token-preauth-max-lifetime"
            label="Maximum token lifetime (seconds)"
          >
            <Input
              type="number"
              min={60}
              max={86400}
              step={1}
              value={draft.maximumLifetimeSeconds}
              disabled={disabled}
              required
              onChange={(event) =>
                onDraftChange({
                  ...draft,
                  maximumLifetimeSeconds: event.target.value,
                })
              }
            />
          </AccessField>
        </div>
      )}
    </div>
  )
}

/** The token list: one row per token, Revoke only while a token is active. */
export function APITokensTable({
  tokens,
  busy,
  onRevoke,
  onRotate,
  groupNames,
}: {
  readonly tokens: readonly APIToken[]
  readonly groupNames?: ReadonlyMap<string, string>
  readonly busy: boolean
  readonly onRevoke: (token: APIToken) => void
  readonly onRotate?: (token: APIToken) => void
}) {
  const [sort, setSort] = useState<TableSort<TokenSortKey>>({
    key: 'name',
    direction: 'ascending',
  })
  return (
    <Table
      caption="API tokens"
      rows={sortAPITokens(tokens, sort)}
      sort={sort}
      onSortChange={setSort}
      empty="No API token matches the search."
      rowKey={(token) => token.id}
      stickyHeader
      layout="cards"
      columns={[
        {
          key: 'name',
          header: 'Name',
          sortKey: 'name',
          primary: true,
          render: (token) => token.name,
        },
        {
          key: 'scopes',
          header: 'Actions and scope',
          render: (token) => (
            <div className="flex flex-col gap-1">
              <Permissions terms={token} groupNames={groupNames} />
              {token.preauthorizationGrant && (
                <span className="block text-xs text-ink-muted">
                  Group:{' '}
                  {groupNames?.get(token.preauthorizationGrant.targetGroupId) ??
                    token.preauthorizationGrant.targetGroupId}{' '}
                  · Variant: {token.preauthorizationGrant.endpointUpdateVariant}
                  {token.preauthorizationGrant.placement !== null
                    ? ` · Placement: ${token.preauthorizationGrant.placement}`
                    : ''}{' '}
                  · Max lifetime:{' '}
                  {token.preauthorizationGrant.maximumLifetimeSeconds}s
                </span>
              )}
            </div>
          ),
        },
        {
          key: 'expiresAt',
          header: 'Expires',
          sortKey: 'expiresAt',
          render: (token) => (
            <Timestamp value={{ kind: 'rfc3339', value: token.expiresAt }} />
          ),
        },
        {
          key: 'lastUsedAt',
          header: 'Last used',
          sortKey: 'lastUsedAt',
          render: (token) =>
            token.lastUsedAt === null ? (
              'Never used'
            ) : (
              <Timestamp value={{ kind: 'rfc3339', value: token.lastUsedAt }} />
            ),
        },
        {
          key: 'revokedAt',
          header: 'Status',
          sortKey: 'revokedAt',
          render: (token) => (
            <>
              <AccessStatus {...apiTokenStatus(token.revokedAt !== null)} />
              {token.revokedAt !== null && (
                <span className="block text-xs text-ink-muted">
                  <Timestamp
                    value={{ kind: 'rfc3339', value: token.revokedAt }}
                  />{' '}
                  <TokenRevoker token={token} />
                </span>
              )}
            </>
          ),
        },
        {
          key: 'id',
          header: 'Actions',
          render: (token) =>
            token.revokedAt === null ? (
              <div className={accessActionsClassName}>
                {token.canRotate && onRotate && (
                  <Button
                    variant="secondary"
                    disabled={busy}
                    onClick={() => onRotate(token)}
                  >
                    Rotate
                  </Button>
                )}
                <Button
                  variant="destructive"
                  disabled={busy}
                  onClick={() => onRevoke(token)}
                >
                  Revoke
                </Button>
              </div>
            ) : null,
        },
      ]}
    />
  )
}

type APITokensPanelProps = {
  readonly showActivity?: boolean
  readonly onShowActivity?: (open: boolean) => void
}

export function APITokensPanel({
  showActivity = false,
  onShowActivity,
}: APITokensPanelProps) {
  const { hasCapability } = useCapabilities()
  const [showRevoked, setShowRevoked] = useState(true)
  const [query, setQuery] = useState('')
  if (!hasCapability('access.mutate'))
    return <PermissionState capability="access.mutate" />
  if (showActivity)
    return (
      <section
        aria-labelledby="token-activity-heading"
        className="grid min-w-0 gap-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 id="token-activity-heading">API token activity</h2>
          <Button variant="secondary" onClick={() => onShowActivity?.(false)}>
            Back to API tokens
          </Button>
        </div>
        <TokenAudit />
      </section>
    )
  return (
    <APITokensView
      onShowActivity={onShowActivity}
      showRevoked={showRevoked}
      setShowRevoked={setShowRevoked}
      query={query}
      setQuery={setQuery}
    />
  )
}

function useTokenDeviceGroups(enabled: boolean) {
  const [groups, setGroups] = useState<readonly DeviceGroup[]>([])
  useEffect(() => {
    if (!enabled) return
    let active = true
    loadAllDeviceGroups()
      .then((items) => {
        if (active) setGroups(items)
      })
      .catch(() => {})
    return () => {
      active = false
    }
  }, [enabled])
  return enabled ? groups : []
}

function namesByGroup(groups: readonly DeviceGroup[]): GroupNames {
  return new Map(groups.map((group) => [group.id, group.name]))
}

function APITokensView({
  onShowActivity,
  showRevoked,
  setShowRevoked,
  query,
  setQuery,
}: {
  readonly onShowActivity?: (open: boolean) => void
  readonly showRevoked: boolean
  readonly setShowRevoked: (showRevoked: boolean) => void
  readonly query: string
  readonly setQuery: (query: string) => void
}) {
  const { hasAdministrativeCapability, hasCapability, hasFleetCapability } =
    useCapabilities()
  // Listing is the one read here; a failed mint or revoke keeps its own error.
  const { state: tokens, reload: reloadTokens } = useConsoleQuery({
    key: 'api-tokens',
    load: () => api.list(),
    missing: 'The latest API tokens',
  })
  const [error, setError] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [createOpen, setCreateOpen] = useState(false)
  const [mode, setMode] = useState<TokenMode>('fleet-config')
  const [enrolmentProfiles, setEnrolmentProfiles] = useState(false)
  const [deviceSecrets, setDeviceSecrets] = useState(false)
  const [enrolmentPreauthorizations, setEnrolmentPreauthorizations] =
    useState(false)
  const [preauthDraft, setPreauthDraft] = useState<PreauthorizationGrantDraft>(
    defaultPreauthorizationGrantDraft,
  )
  const reload = reloadTokens
  const [actions, setActions] = useState<readonly TokenAction[]>([])
  const [scope, setScope] = useState<AssignmentScope>(fleetScope)
  const [selected, setSelected] = useState<readonly APITokenScope[]>([])
  const [expiresAt, setExpiresAt] = useState('')
  const [openedAt, setOpenedAt] = useState(0)
  const openedExpiry = tokenExpiryPreset(maximumExpiryDays, openedAt)
  const [issued, setIssued] = useState<TokenReceipt | null>(null)
  const [pendingRotate, setPendingRotate] = useState<APIToken | null>(null)
  const [pendingRevoke, setPendingRevoke] = useState<APIToken | null>(null)
  const mutationGuard = useRef(false)
  const [mutationInFlight, setMutationInFlight] = useState(false)

  // Table labels fall back to IDs if the group catalogue is unavailable.
  const hasGroupTokens =
    tokens.status === 'ready' &&
    tokens.data.some(
      (token) =>
        token.preauthorizationGrant !== undefined ||
        token.scope?.kind === 'groups',
    )
  const groups = useTokenDeviceGroups(
    hasCapability('device-groups.read') &&
      ((createOpen && mode === 'agent' && enrolmentPreauthorizations) ||
        hasGroupTokens),
  )
  const groupNames = namesByGroup(groups)

  const canIssueAgent = hasAdministrativeCapability('access.mutate')
  const canGrantEnrolmentProfiles =
    hasAdministrativeCapability('identity.manage')
  const canGrantPreauthorizations = hasCapability('device.approve')
  const canGrantDeviceSecrets = hasCapability('device-secrets.reveal')
  const availableReadScopes = readScopeOptions
    .filter(([, capability]) => hasCapability(capability))
    .map(([scope]) => scope)
  const availableFleetScopes = fleetConfigScopes.filter((scope) =>
    hasFleetCapability(scope),
  )
  const availableScopes: readonly APITokenScope[] =
    mode === 'read' ? availableReadScopes : availableFleetScopes
  const canRotate = (token: APIToken) =>
    token.canRotate &&
    (token.actions
      ? actionProblem(
          token.actions,
          token.scope,
          hasAdministrativeCapability,
        ) === null
      : token.scopes.every((scope) => {
          switch (scope) {
            case 'agent:operations':
              return canIssueAgent
            case 'agent:enrolment-profiles':
              return canGrantEnrolmentProfiles
            case 'agent:device-secrets':
              return canGrantDeviceSecrets
            case 'agent:enrolment-preauthorizations':
              return canGrantPreauthorizations
            default:
              return [...availableReadScopes, ...availableFleetScopes].some(
                (allowed) => allowed === scope,
              )
          }
        }))
  const selectedScopes: readonly APITokenScope[] =
    mode === 'agent'
      ? canIssueAgent
        ? agentCredentialScopes(
            canGrantEnrolmentProfiles && enrolmentProfiles,
            canGrantDeviceSecrets && deviceSecrets,
            canGrantPreauthorizations && enrolmentPreauthorizations,
          )
        : []
      : selected.filter((scope) => availableScopes.includes(scope))
  const problem = actionProblem(actions, scope, hasAdministrativeCapability)
  const canMint =
    mode === 'selected'
      ? problem === null &&
        (scope.kind === 'fleet' || scope.deviceGroupIds.length > 0)
      : selectedScopes.length > 0
  const createTitle =
    mode === 'agent' || mode === 'selected'
      ? 'New agent credential'
      : mode === 'read'
        ? 'New read-only API token'
        : 'New API token'

  const closeDrawer = () => {
    if (mutationGuard.current) return
    setCreateOpen(false)
    setPendingRotate(null)
    setIssued(null)
    setName('')
    setError(null)
  }

  const openCreate = (nextMode: TokenMode) => {
    setMode(nextMode)
    setActions([])
    setScope(fleetScope)
    setSelected([])
    setEnrolmentProfiles(false)
    setDeviceSecrets(false)
    setEnrolmentPreauthorizations(false)
    setPreauthDraft(defaultPreauthorizationGrantDraft)
    const now = Date.now()
    setOpenedAt(now)
    setExpiresAt(tokenExpiryPreset(maximumExpiryDays, now))
    setError(null)
    setCreateOpen(true)
  }

  const mint = async (event: FormEvent) => {
    event.preventDefault()
    if (mutationGuard.current || !canMint) return
    let preauthorizationGrant: APITokenPreauthorizationGrant | undefined
    if (mode === 'agent' && enrolmentPreauthorizations) {
      const built = buildPreauthorizationGrant(preauthDraft)
      if (built === null) {
        setError(
          'Select a target device group and a maximum lifetime between 60 and 86,400 seconds.',
        )
        return
      }
      preauthorizationGrant = built
    }
    mutationGuard.current = true
    setMutationInFlight(true)
    try {
      const terms: TokenTerms =
        mode === 'selected'
          ? { actions, scope }
          : { scopes: selectedScopes, preauthorizationGrant }
      const minted = await api.mint({
        name,
        ...terms,
        expiresAt: new Date(`${expiresAt}Z`).toISOString(),
      })
      setIssued(minted)
      setCreateOpen(false)
      setName('')
      setSelected([])
      setEnrolmentProfiles(false)
      setDeviceSecrets(false)
      setEnrolmentPreauthorizations(false)
      setPreauthDraft(defaultPreauthorizationGrantDraft)
      setError(null)
      reload()
    } catch (reason) {
      setError(message(reason))
    } finally {
      mutationGuard.current = false
      setMutationInFlight(false)
    }
  }
  const rotate = async (token: APIToken) => {
    if (mutationGuard.current) return
    mutationGuard.current = true
    setMutationInFlight(true)
    try {
      const result = await api.rotate(token.id)
      setIssued({
        token: result.token,
        secret: result.secret,
        previous: { token, expiresAt: result.previousExpiresAt },
      })
      setPendingRotate(null)
      setError(null)
      reload()
    } catch (reason) {
      setError(message(reason))
    } finally {
      mutationGuard.current = false
      setMutationInFlight(false)
    }
  }
  const revoke = async (token: APIToken) => {
    if (mutationGuard.current) return
    mutationGuard.current = true
    setMutationInFlight(true)
    try {
      await api.revoke(token.id)
      setPendingRevoke(null)
      setError(null)
      reload()
    } catch (reason) {
      setPendingRevoke(null)
      setError(message(reason))
    } finally {
      mutationGuard.current = false
      setMutationInFlight(false)
    }
  }
  const canFilter =
    (tokens.status === 'ready' || tokens.status === 'partial') &&
    tokens.data.length > 0

  return (
    <div className="flex min-w-0 flex-col gap-3">
      <FilterBar label="API token list controls">
        <div
          role="search"
          aria-label="API token filters"
          className="flex min-w-0 flex-wrap items-center gap-3"
        >
          <Input
            type="search"
            className="w-52 max-w-full"
            aria-label="Search API tokens"
            placeholder="Search by name or scope"
            value={query}
            disabled={!canFilter}
            onChange={(event) => setQuery(event.target.value)}
          />
          <label className="flex items-center gap-2 text-sm text-ink">
            <input
              className="size-4 accent-[var(--color-bg-accent)]"
              type="checkbox"
              checked={showRevoked}
              disabled={!canFilter}
              onChange={(event) => setShowRevoked(event.target.checked)}
            />
            Show revoked tokens
          </label>
        </div>
        <div className={accessActionsClassName}>
          {canIssueAgent && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => openCreate('agent')}
            >
              New agent credential
            </Button>
          )}
          <Button size="sm" onClick={() => openCreate('fleet-config')}>
            New API token
          </Button>
          {availableReadScopes.length > 0 && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => openCreate('read')}
            >
              New read-only API token
            </Button>
          )}
        </div>
      </FilterBar>
      <RevokeAPITokenConfirmation
        token={pendingRevoke}
        busy={mutationInFlight}
        onCancel={() => setPendingRevoke(null)}
        onConfirm={() => {
          if (pendingRevoke) void revoke(pendingRevoke)
        }}
      />
      {error && !createOpen && !pendingRotate && <ErrorState message={error} />}
      <CreateDrawer
        open={createOpen || pendingRotate !== null || issued !== null}
        dirty={
          createOpen &&
          (name !== '' ||
            expiresAt !== openedExpiry ||
            selected.length > 0 ||
            mode === 'selected' ||
            enrolmentProfiles ||
            deviceSecrets ||
            enrolmentPreauthorizations)
        }
        title={
          issued
            ? issued.previous
              ? 'API token rotated'
              : 'API token created'
            : pendingRotate
              ? 'Rotate API token'
              : createTitle
        }
        onClose={closeDrawer}
        busy={mutationInFlight}
      >
        {issued ? (
          <APITokenReceipt
            issued={issued}
            groupNames={groupNames}
            origin={window.location.origin}
            onDone={closeDrawer}
            onRevoke={(token) => {
              closeDrawer()
              setPendingRevoke(token)
            }}
          />
        ) : pendingRotate ? (
          <div className="flex flex-col gap-4">
            <p>
              Issue a replacement for <strong>{pendingRotate.name}</strong> with
              the same name and permissions. The old token will expire within
              one day, or sooner if it is already due to expire. Update any
              automation that uses it before then.
            </p>
            <Permissions terms={pendingRotate} groupNames={groupNames} />
            <div className={accessActionsClassName}>
              <Button
                disabled={mutationInFlight}
                onClick={() => void rotate(pendingRotate)}
              >
                Rotate
              </Button>
            </div>
          </div>
        ) : (
          <form className="flex flex-col gap-4" onSubmit={mint}>
            <AccessField id="api-token-name" label="Token name">
              <Input
                value={name}
                onChange={(event) => setName(event.target.value)}
                disabled={mutationInFlight}
                required
                maxLength={128}
              />
            </AccessField>
            {(mode === 'agent' || mode === 'selected') && (
              <fieldset
                disabled={mutationInFlight}
                className="flex flex-col gap-2"
              >
                <legend>Credential access</legend>
                <label>
                  <input
                    type="radio"
                    name="credential-access"
                    checked={mode === 'agent'}
                    onChange={() => setMode('agent')}
                  />{' '}
                  Full access
                </label>
                <label>
                  <input
                    type="radio"
                    name="credential-access"
                    checked={mode === 'selected'}
                    onChange={() => {
                      setEnrolmentProfiles(false)
                      setDeviceSecrets(false)
                      setEnrolmentPreauthorizations(false)
                      setPreauthDraft(defaultPreauthorizationGrantDraft)
                      setMode('selected')
                    }}
                  />{' '}
                  Selected actions
                </label>
              </fieldset>
            )}
            {mode === 'selected' ? (
              <>
                <p>
                  Only the actions you select are allowed. This token cannot
                  issue credentials or approve scripts. Device access follows
                  current group membership.
                </p>
                <ScopeFields
                  scope={scope}
                  onChange={setScope}
                  disabled={mutationInFlight}
                  emptySelection="Select at least one device group."
                />
                <fieldset
                  className="flex flex-col gap-2"
                  disabled={mutationInFlight}
                >
                  <legend>API actions</legend>
                  {tokenActions.map((action) => (
                    <label
                      key={action}
                      className="flex items-center gap-2 text-sm text-ink"
                    >
                      <input
                        type="checkbox"
                        checked={actions.includes(action)}
                        onChange={(event) =>
                          setActions(
                            event.target.checked
                              ? [...actions, action]
                              : actions.filter((item) => item !== action),
                          )
                        }
                      />
                      <ScopeLabel scope={action} />
                    </label>
                  ))}
                </fieldset>
                {problem && <p>{problem}</p>}
              </>
            ) : mode === 'agent' ? (
              <>
                <ScopeLabel scope="agent:operations" />
                <p>
                  Issue a credential with your current authority on delegated
                  routes. Anyone holding it can lock, erase or restart devices
                  and issue credentials for you.
                </p>
                {canGrantEnrolmentProfiles && (
                  <AgentEnrolmentProfilesChoice
                    checked={enrolmentProfiles}
                    disabled={mutationInFlight}
                    onChange={setEnrolmentProfiles}
                  />
                )}
                {canGrantPreauthorizations && (
                  <AgentPreauthorisationsChoice
                    checked={enrolmentPreauthorizations}
                    disabled={mutationInFlight}
                    draft={preauthDraft}
                    groups={groups}
                    onCheckedChange={setEnrolmentPreauthorizations}
                    onDraftChange={setPreauthDraft}
                  />
                )}
                {canGrantDeviceSecrets && (
                  <div className="flex flex-col gap-1">
                    <label className="flex items-center gap-2 text-sm text-ink">
                      <input
                        className="size-4 accent-[var(--color-bg-accent)]"
                        type="checkbox"
                        checked={deviceSecrets}
                        disabled={mutationInFlight}
                        onChange={(event) =>
                          setDeviceSecrets(event.target.checked)
                        }
                      />
                      <ScopeLabel scope="agent:device-secrets" />
                    </label>
                    <p className="m-0 text-sm text-ink-soft">
                      Anyone holding this credential can reveal escrowed device
                      secrets without a browser session.
                    </p>
                  </div>
                )}
              </>
            ) : (
              <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
                <legend className="mb-1 text-sm font-medium text-ink">
                  {mode === 'read' ? 'Read scopes' : 'Scopes'}
                </legend>
                {mode === 'read' && (
                  <p className="m-0 text-sm text-ink-soft">
                    Only the selected masked reads are allowed. The token stops
                    working for a read if you lose the matching permission.
                  </p>
                )}
                {availableScopes.map((scope) => (
                  <label
                    className="flex items-center gap-2 text-sm text-ink"
                    key={scope}
                  >
                    <input
                      className="size-4 accent-[var(--color-bg-accent)]"
                      type="checkbox"
                      checked={selected.includes(scope)}
                      disabled={mutationInFlight}
                      onChange={(event) =>
                        setSelected(
                          event.target.checked
                            ? [...selected, scope]
                            : selected.filter((item) => item !== scope),
                        )
                      }
                    />
                    <ScopeLabel scope={scope} />
                  </label>
                ))}
              </fieldset>
            )}
            <APITokenExpiryField
              value={expiresAt}
              openedAt={openedAt}
              onChange={setExpiresAt}
              disabled={mutationInFlight}
            />
            <FactList
              label="Credential review"
              items={[
                { label: 'Purpose', value: tokenPurpose[mode] },
                {
                  label: 'Device scope',
                  value:
                    mode === 'selected'
                      ? scope.kind === 'fleet'
                        ? 'All devices'
                        : `${scope.deviceGroupIds.length} selected device ${scope.deviceGroupIds.length === 1 ? 'group' : 'groups'}`
                      : 'Within your permitted access',
                },
                {
                  label: 'Expiry (UTC)',
                  value: Number.isFinite(Date.parse(`${expiresAt}Z`)) ? (
                    <Timestamp
                      value={{
                        kind: 'rfc3339',
                        value: new Date(`${expiresAt}Z`).toISOString(),
                      }}
                    />
                  ) : null,
                },
              ]}
            />
            <div className={accessActionsClassName}>
              <Button type="submit" disabled={!canMint || mutationInFlight}>
                {mode === 'agent' ? 'Issue agent credential' : 'Mint API token'}
              </Button>
            </div>
          </form>
        )}
        {error && (createOpen || pendingRotate) && (
          <ErrorState message={error} />
        )}
      </CreateDrawer>
      <QueryBoundary
        state={tokens}
        subject="API tokens"
        capability="access.mutate"
        onRetry={reload}
        empty={{
          when: (items) => items.length === 0,
          view: (
            <DataEmptyState
              kind="no-data"
              subject="API tokens"
              description="No API tokens have been created."
            />
          ),
        }}
      >
        {(items) => (
          <APITokensTable
            tokens={filterAPITokens(
              visibleAPITokens(items, showRevoked),
              query,
            ).map((token) => ({
              ...token,
              canRotate: canRotate(token),
            }))}
            groupNames={groupNames}
            busy={
              mutationInFlight || tokens.status !== 'ready' || tokens.refreshing
            }
            onRevoke={(token) => setPendingRevoke(token)}
            onRotate={(token) => {
              setError(null)
              setPendingRotate(token)
            }}
          />
        )}
      </QueryBoundary>
      {onShowActivity && (
        <div>
          <Button variant="secondary" onClick={() => onShowActivity(true)}>
            Show API token audit log
          </Button>
        </div>
      )}
    </div>
  )
}
