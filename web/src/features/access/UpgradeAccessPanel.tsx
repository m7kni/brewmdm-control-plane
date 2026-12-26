import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router'
import {
  Badge,
  Button,
  Checkbox,
  NativeSelect,
  NativeSelectOption,
} from '@m7kni/ui'
import {
  ConfirmWithBlastRadius,
  DataEmptyState,
  DataLoadingState,
  ErrorState,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  consoleHTTPStatusMessage,
} from '../../lib/console-api-error'
import type {
  AccessApiClient,
  ConfirmUpgradePlanMapping,
  UpgradeDeviceGroup,
  UpgradeDormantLimit,
  UpgradeLimitedPerson,
  UpgradeMappingPlan,
  UpgradeMissingWinner,
  UpgradePlanView,
  UpgradeScope,
} from './access-api'
import {
  AccessDetails,
  AccessMessage,
  AccessSection,
  accessActionsClassName,
  accessCopyClassName,
} from './access-presentation'

const rfc3339 = (value: string) => ({ kind: 'rfc3339' as const, value })

function mappingKey(connectionId: string, externalGroupId: string): string {
  return `${connectionId}:${externalGroupId}`
}

function personHeading(person: {
  readonly displayName: string | null
  readonly directoryUsername: string | null
  readonly userId: string
}): string {
  if (person.displayName && person.directoryUsername) {
    return `${person.displayName} (${person.directoryUsername})`
  }
  return person.displayName ?? person.directoryUsername ?? person.userId
}

function formatRoleSource(source: string | null): string {
  switch (source) {
    case 'local':
      return 'Local assignment'
    case 'scim':
      return 'Directory (SCIM)'
    case 'jit':
      return 'Just-in-time sign-in'
    case 'emergency':
      return 'Emergency Owner'
    default:
      return 'Recorded before provenance'
  }
}

function formatGroupList(
  groupIds: readonly string[],
  groupNames: ReadonlyMap<string, UpgradeDeviceGroup>,
): string {
  if (groupIds.length === 0) return 'Empty group limit (0 devices)'
  return groupIds
    .map((id) => {
      const group = groupNames.get(id)
      if (!group) return id
      return group.eligible ? group.name : `${group.name} (ineligible)`
    })
    .join(', ')
}

function describeSplitReason(reason: string): string {
  switch (reason) {
    case 'unrestricted-member-conflict':
      return 'This mapping includes both unrestricted and group-limited members. Split the directory group so fleet-wide and scoped people are in separate groups.'
    case 'divergent-member-scopes':
      return 'Limited members of this mapping hold different device-group scopes that cannot be reproduced by equal-role scope union. Split the directory group by scope.'
    default:
      return reason
  }
}

function describeUpgradeError(error: unknown, fallback: string): string {
  if (error instanceof ConsoleAPIError && error.cause.kind === 'http-status') {
    if (error.cause.code === 'step-up-required') {
      return consoleAPIErrorMessage(error, 'write')
    }
    if (error.cause.code === 'upgrade-plan-stale') {
      return 'Access state changed while you were reviewing. Refresh before trying again.'
    }
    if (error.cause.code === 'upgrade-plan-conflict') {
      return 'This change conflicts with current roles, scopes or directory mappings. Refresh to review the latest blockers.'
    }
    return `${fallback} ${consoleHTTPStatusMessage(error.cause.status, 'write')}`
  }
  return `${fallback} Refresh before trying again.`
}

type PendingAdminAction =
  | { readonly kind: 'grant-fleet'; readonly person: UpgradeLimitedPerson }
  | { readonly kind: 'replace-limited'; readonly person: UpgradeLimitedPerson }

export function UpgradeAccessPanel({
  api,
  capabilityLabel,
  onOpenRolesTab,
  onAccessMutated,
}: {
  readonly api: Pick<
    AccessApiClient,
    | 'getUpgradePlan'
    | 'confirmUpgradePlan'
    | 'replaceLimitedAdmin'
    | 'setDeviceGroupScope'
  >
  readonly capabilityLabel: (capability: string) => string
  readonly onOpenRolesTab: () => void
  readonly onAccessMutated: () => void
}) {
  const [plan, setPlan] = useState<UpgradePlanView | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [draftScopes, setDraftScopes] = useState<
    Readonly<Record<string, UpgradeScope>>
  >({})
  const [busy, setBusy] = useState(false)
  const [feedback, setFeedback] = useState<{
    readonly failed: boolean
    readonly text: string
  } | null>(null)
  const [pendingAction, setPendingAction] = useState<PendingAdminAction | null>(
    null,
  )
  const [selectedAlternative, setSelectedAlternative] = useState<string>('')

  const applyLoadedPlan = useCallback((next: UpgradePlanView) => {
    setPlan(next)
    const initialDrafts: Record<string, UpgradeScope> = {}
    for (const mapping of next.mappings) {
      initialDrafts[mappingKey(mapping.connectionId, mapping.externalGroupId)] =
        mapping.proposedScope
    }
    setDraftScopes(initialDrafts)
    setSelectedAlternative((current) => {
      if (
        current !== '' &&
        next.roleAlternatives.some(
          (alt) => `${alt.role}:${alt.customRoleId ?? ''}` === current,
        )
      ) {
        return current
      }
      const first = next.roleAlternatives[0]
      return first ? `${first.role}:${first.customRoleId ?? ''}` : ''
    })
  }, [])

  const [refreshAttempt, setRefreshAttempt] = useState(0)

  const load = useCallback(() => {
    setLoading(true)
    setLoadError(null)
    setRefreshAttempt((attempt) => attempt + 1)
  }, [])

  useEffect(() => {
    let live = true
    void api.getUpgradePlan().then(
      (next) => {
        if (!live) return
        applyLoadedPlan(next)
        setLoadError(null)
        setLoading(false)
      },
      (error: unknown) => {
        if (!live) return
        setLoadError(
          describeUpgradeError(
            error,
            'Upgrade access plan could not be loaded.',
          ),
        )
        setLoading(false)
      },
    )
    return () => {
      live = false
    }
  }, [api, applyLoadedPlan, refreshAttempt])

  const groupNames = useMemo(() => {
    const map = new Map<string, UpgradeDeviceGroup>()
    for (const group of plan?.deviceGroups ?? []) {
      map.set(group.id, group)
    }
    return map
  }, [plan])

  const eligibleGroups = useMemo(
    () => (plan?.deviceGroups ?? []).filter((group) => group.eligible),
    [plan],
  )

  const limitedAdmins = useMemo(
    () =>
      (plan?.limitedPeople ?? []).filter(
        (person) => person.needsAdminResolution,
      ),
    [plan],
  )

  const otherLimitedPeople = useMemo(
    () =>
      (plan?.limitedPeople ?? []).filter(
        (person) => !person.needsAdminResolution,
      ),
    [plan],
  )

  const comparedAlternative = useMemo(
    () =>
      (plan?.roleAlternatives ?? []).find(
        (alt) =>
          `${alt.role}:${alt.customRoleId ?? ''}` === selectedAlternative,
      ) ?? null,
    [plan, selectedAlternative],
  )

  const setMappingScope = (
    mapping: UpgradeMappingPlan,
    scope: UpgradeScope,
  ) => {
    const key = mappingKey(mapping.connectionId, mapping.externalGroupId)
    setDraftScopes((previous) => ({ ...previous, [key]: scope }))
  }

  const toggleMappingGroup = (mapping: UpgradeMappingPlan, groupId: string) => {
    const key = mappingKey(mapping.connectionId, mapping.externalGroupId)
    const current = draftScopes[key] ?? mapping.proposedScope
    const existing = current.kind === 'groups' ? current.deviceGroupIds : []
    const nextIds = existing.includes(groupId)
      ? existing.filter((id) => id !== groupId)
      : [...existing, groupId].sort()
    setMappingScope(mapping, { kind: 'groups', deviceGroupIds: nextIds })
  }

  const executePendingAdminAction = async () => {
    if (plan === null || pendingAction === null) return
    setBusy(true)
    setFeedback(null)
    try {
      if (pendingAction.kind === 'grant-fleet') {
        await api.setDeviceGroupScope(pendingAction.person.userId, null)
        const refreshed = await api.getUpgradePlan()
        applyLoadedPlan(refreshed)
        onAccessMutated()
        setFeedback({
          failed: false,
          text: `Granted fleet-wide access to ${personHeading(pendingAction.person)}. Confirm the upgrade plan once all blockers are resolved.`,
        })
      } else {
        const updated = await api.replaceLimitedAdmin({
          expectedVersion: plan.version,
          userId: pendingAction.person.userId,
        })
        applyLoadedPlan(updated)
        onAccessMutated()
        setFeedback({
          failed: false,
          text: `Replaced ${personHeading(pendingAction.person)} with ${plan.limitedAdministrator.name} while preserving their assigned device groups.`,
        })
      }
      setPendingAction(null)
    } catch (error) {
      setFeedback({
        failed: true,
        text: describeUpgradeError(
          error,
          'The role change could not be saved.',
        ),
      })
    } finally {
      setBusy(false)
    }
  }

  const confirmPlan = async () => {
    if (plan === null) return
    setBusy(true)
    setFeedback(null)
    try {
      const mappings: ConfirmUpgradePlanMapping[] = plan.mappings.map(
        (mapping) => {
          const key = mappingKey(mapping.connectionId, mapping.externalGroupId)
          return {
            connectionId: mapping.connectionId,
            externalGroupId: mapping.externalGroupId,
            scope: draftScopes[key] ?? mapping.proposedScope,
          }
        },
      )
      const updated = await api.confirmUpgradePlan({
        expectedVersion: plan.version,
        confirmed: true,
        mappings,
      })
      applyLoadedPlan(updated)
      setFeedback({
        failed: false,
        text: 'Upgrade plan confirmed and saved. Active roles, scopes and pending decisions remain unchanged.',
      })
    } catch (error) {
      setFeedback({
        failed: true,
        text: describeUpgradeError(
          error,
          'Upgrade plan could not be confirmed.',
        ),
      })
    } finally {
      setBusy(false)
    }
  }

  if (loading && plan === null) {
    return <DataLoadingState label="Loading upgrade access plan" />
  }

  if (loadError !== null && plan === null) {
    return (
      <ErrorState
        message={loadError}
        action={
          <Button variant="outline" size="sm" onClick={() => void load()}>
            Try again
          </Button>
        }
      />
    )
  }

  if (plan === null) return null

  const otherPeopleColumns: readonly TableColumn<UpgradeLimitedPerson>[] = [
    {
      key: 'userId',
      header: 'Person',
      primary: true,
      render: (person) => personHeading(person),
    },
    {
      key: 'role',
      header: 'Role',
      render: (person) =>
        person.customRoleName
          ? `${person.customRoleName} (${person.role})`
          : person.role,
    },
    {
      key: 'roleSource',
      header: 'Role source',
      render: (person) => formatRoleSource(person.roleSource),
    },
    {
      key: 'scope',
      header: 'Current limit',
      render: (person) =>
        person.scope.kind === 'groups'
          ? formatGroupList(person.scope.deviceGroupIds, groupNames)
          : 'All devices',
    },
    {
      key: 'carryOverAutomatically',
      header: 'Upgrade handling',
      render: (person) =>
        person.removed
          ? 'Permanently removed. The role and limit stay in history only. Confirmation grants no access.'
          : person.carryOverAutomatically
            ? 'Carries over automatically'
            : person.missingWinner
              ? 'Missing winning directory mapping'
              : `Directory mapping (${person.matchingMappings.filter((m) => m.winning).length} winning)`,
    },
  ]

  const dormantColumns: readonly TableColumn<UpgradeDormantLimit>[] = [
    {
      key: 'userId',
      header: 'Person',
      primary: true,
      render: (item) => personHeading(item),
    },
    {
      key: 'reason',
      header: 'Reason',
      render: (item) =>
        item.reason === 'owner-role'
          ? 'Owner (always fleet-wide)'
          : 'No console role',
    },
    {
      key: 'deviceGroupIds',
      header: 'Stored dormant groups',
      render: (item) => formatGroupList(item.deviceGroupIds, groupNames),
    },
  ]

  const missingWinnerColumns: readonly TableColumn<UpgradeMissingWinner>[] = [
    {
      key: 'userId',
      header: 'Person',
      primary: true,
      render: (item) => personHeading(item),
    },
    {
      key: 'storedRole',
      header: 'Stored role',
      render: (item) => item.storedRole,
    },
    {
      key: 'winningRole',
      header: 'Current winning mapping',
      render: (item) => item.winningRole ?? 'None',
    },
    {
      key: 'limited',
      header: 'Limited',
      render: (item) => (item.limited ? 'Yes' : 'No'),
    },
  ]

  return (
    <div className="flex min-w-0 flex-col gap-4" data-upgrade-access-panel="">
      <AccessSection
        eyebrow="Release A preparation"
        title="Upgrade access"
        label="Upgrade access plan"
        actions={
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={loading || busy}
            onClick={() => void load()}
          >
            Refresh
          </Button>
        }
      >
        <p className={accessCopyClassName}>
          Review every limited person, dormant limit and directory group mapping
          before upgrading to multi-role storage. Reading this page changes
          nothing. Confirming saves the conversion plan once and leaves active
          roles, scopes and pending decisions unchanged.
        </p>
        <AccessDetails
          rows={[
            [
              'Plan status',
              plan.confirmed ? (
                <Badge key="status" variant="default">
                  Confirmed
                </Badge>
              ) : plan.drifted ? (
                <Badge key="status" variant="destructive">
                  Drifted since last confirmation
                </Badge>
              ) : plan.planRequired ? (
                <Badge key="status" variant="secondary">
                  Confirmation required
                </Badge>
              ) : (
                <Badge key="status" variant="outline">
                  No limited people
                </Badge>
              ),
            ],
            [
              'Last confirmed',
              plan.confirmedAt ? (
                <Timestamp
                  key="confirmed-at"
                  value={rfc3339(plan.confirmedAt)}
                />
              ) : (
                'Not confirmed'
              ),
            ],
            [
              'Snapshot version',
              <code key="version">{plan.version.slice(0, 12)}</code>,
            ],
          ]}
        />
        {loadError !== null ? (
          <AccessMessage failed>{loadError}</AccessMessage>
        ) : null}
        {feedback !== null ? (
          <AccessMessage failed={feedback.failed}>
            {feedback.text}
          </AccessMessage>
        ) : null}
        {plan.blockers.length > 0 ? (
          <div className="flex flex-col gap-2 border border-status-fail/40 bg-status-fail/5 p-3">
            <p className="m-0 text-sm font-semibold text-status-fail">
              Blockers to resolve before confirming ({plan.blockers.length})
            </p>
            <ul className="m-0 list-disc pl-5 text-sm text-ink">
              {plan.blockers.map((blocker, index) => (
                <li key={`${blocker.code}-${index}`}>{blocker.message}</li>
              ))}
            </ul>
          </div>
        ) : null}
      </AccessSection>

      <AccessSection
        title="Limited administrators"
        label="Limited administrators"
      >
        <p className={accessCopyClassName}>
          Each limited administrator who has not been permanently removed must
          be resolved explicitly before upgrading: grant fleet-wide access or
          replace the role while keeping their current device-group limit.
          Directory-controlled people must be changed through directory group
          mappings rather than local replacement.
        </p>
        {limitedAdmins.length === 0 ? (
          <DataEmptyState
            kind="no-data"
            subject="limited administrators"
            description="No limited administrators require resolution."
          />
        ) : (
          <div className="flex flex-col gap-4">
            <div className="flex flex-col gap-2 border border-border p-3">
              <p className="m-0 text-sm font-semibold text-ink">
                {plan.limitedAdministrator.name} (
                {plan.limitedAdministrator.capabilities.length} capabilities)
              </p>
              <p className={accessCopyClassName}>
                Before replacing a limited administrator, review the{' '}
                {plan.limitedAdministrator.lostCapabilities.length} dropped
                capabilities below. Access management, governance, fleet
                configuration and enrolment links already required fleet-wide
                access; remote MDM operations, script management and software
                management are also dropped.
              </p>
              {plan.limitedAdministrator.conflictingName ? (
                <AccessMessage failed>
                  An active custom role named {plan.limitedAdministrator.name}{' '}
                  exists with a different capability set. Rename or retire that
                  role in Roles before using automatic replacement.
                </AccessMessage>
              ) : null}
              {plan.limitedAdministrator.roleCatalogueFull ? (
                <AccessMessage failed>
                  The live custom role catalogue is full. Retire an unused
                  custom role before creating {plan.limitedAdministrator.name}.
                </AccessMessage>
              ) : null}
              <ul className="m-0 list-disc pl-5 text-sm text-ink">
                {plan.limitedAdministrator.lostCapabilities.map((loss) => (
                  <li key={loss.capability}>
                    <code>{loss.capability}</code> (
                    {capabilityLabel(loss.capability)}) - {loss.note}
                  </li>
                ))}
              </ul>
              {plan.roleAlternatives.length > 0 ? (
                <div className="mt-2 flex flex-col gap-2 border-t border-border pt-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <label
                      htmlFor="upgrade-compare-role"
                      className="text-sm font-medium text-ink"
                    >
                      Compare named losses for another role
                    </label>
                    <NativeSelect
                      id="upgrade-compare-role"
                      aria-label="Compare named losses for another role"
                      value={selectedAlternative}
                      onChange={(event) =>
                        setSelectedAlternative(event.target.value)
                      }
                    >
                      {plan.roleAlternatives.map((alt) => {
                        const value = `${alt.role}:${alt.customRoleId ?? ''}`
                        return (
                          <NativeSelectOption key={value} value={value}>
                            {alt.name}
                            {alt.directoryAllowed
                              ? ' (directory or local)'
                              : ' (local only)'}
                          </NativeSelectOption>
                        )
                      })}
                    </NativeSelect>
                  </div>
                  {comparedAlternative !== null ? (
                    <p className={accessCopyClassName}>
                      {comparedAlternative.name} drops{' '}
                      {comparedAlternative.lostCapabilities.length}{' '}
                      capabilities:{' '}
                      {comparedAlternative.lostCapabilities.join(', ')}.
                    </p>
                  ) : null}
                </div>
              ) : null}
            </div>

            {limitedAdmins.map((person) => {
              const canLocalReplace = person.resolutionPaths.includes(
                'replace-with-limited-administrator',
              )
              const needsDirectoryPath = person.resolutionPaths.includes(
                'change-directory-mapping',
              )
              return (
                <div
                  key={person.userId}
                  className="flex flex-col gap-3 border border-border p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="m-0 text-md font-semibold text-ink">
                      {personHeading(person)}
                    </p>
                    <div className={accessActionsClassName}>
                      <Badge variant="secondary">
                        {formatRoleSource(person.roleSource)}
                      </Badge>
                      {person.emptyLimit ? (
                        <Badge variant="outline">Empty group limit</Badge>
                      ) : null}
                      {person.directoryAdminRestoreRisk ? (
                        <Badge variant="destructive">
                          Directory mapping can restore role
                        </Badge>
                      ) : null}
                    </div>
                  </div>
                  <AccessDetails
                    rows={[
                      [
                        'Current limit',
                        person.scope.kind === 'groups'
                          ? formatGroupList(
                              person.scope.deviceGroupIds,
                              groupNames,
                            )
                          : 'All devices',
                      ],
                      [
                        'Named losses with Limited administrator',
                        person.lostCapabilities.join(', '),
                      ],
                    ]}
                  />
                  {needsDirectoryPath ? (
                    <p className={accessCopyClassName}>
                      This person is controlled by directory provisioning or
                      matches a directory mapping that can restore their role. A
                      local replacement is refused so directory authority is
                      never silently converted to local authority. Update their
                      directory group mapping in{' '}
                      <Link to="/settings/authentication" className="underline">
                        Settings &gt; Authentication
                      </Link>{' '}
                      or grant fleet-wide access.
                    </p>
                  ) : null}
                  <div className={accessActionsClassName}>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={busy}
                      onClick={() =>
                        setPendingAction({ kind: 'grant-fleet', person })
                      }
                    >
                      Grant fleet-wide access
                    </Button>
                    {canLocalReplace ? (
                      <>
                        <Button
                          type="button"
                          size="sm"
                          disabled={
                            busy ||
                            plan.limitedAdministrator.conflictingName ||
                            plan.limitedAdministrator.roleCatalogueFull
                          }
                          onClick={() =>
                            setPendingAction({
                              kind: 'replace-limited',
                              person,
                            })
                          }
                        >
                          Replace with {plan.limitedAdministrator.name}
                        </Button>
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          disabled={busy}
                          onClick={onOpenRolesTab}
                        >
                          Open custom roles
                        </Button>
                      </>
                    ) : null}
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </AccessSection>

      <AccessSection title="Other limited people" label="Other limited people">
        {otherLimitedPeople.length === 0 ? (
          <DataEmptyState
            kind="no-data"
            subject="other limited people"
            description="No other people have a device-group limit."
          />
        ) : (
          <Table
            caption="Other limited people"
            columns={otherPeopleColumns}
            rows={otherLimitedPeople}
            rowKey={(person) => person.userId}
            layout="cards"
          />
        )}
      </AccessSection>

      {plan.dormantLimits.length > 0 ? (
        <AccessSection title="Dormant limits" label="Dormant limits">
          <p className={accessCopyClassName}>
            These stored device-group limits do not restrict access today and
            are discarded during conversion.
          </p>
          <Table
            caption="Dormant limits"
            columns={dormantColumns}
            rows={plan.dormantLimits}
            rowKey={(item) => item.userId}
            layout="cards"
          />
        </AccessSection>
      ) : null}

      {plan.missingWinners.length > 0 ? (
        <AccessSection
          title="Missing directory winners"
          label="Missing directory winners"
        >
          <p className={accessCopyClassName}>
            These directory-sourced accounts hold a stored role that does not
            match any winning directory group mapping. Synchronise the directory
            before confirming.
          </p>
          <Table
            caption="Missing directory winners"
            columns={missingWinnerColumns}
            rows={plan.missingWinners}
            rowKey={(item) => item.userId}
            layout="cards"
          />
        </AccessSection>
      ) : null}

      <AccessSection
        title="Directory mapping scopes"
        label="Directory mapping scopes"
      >
        <p className={accessCopyClassName}>
          Only winning mappings for limited directory accounts need a scope
          decision now. Admin takes precedence over Operator, then Auditor.
          Mappings for the winning role combine their groups. Other mappings
          default to fleet-wide.
        </p>
        {plan.mappings.length === 0 ? (
          <DataEmptyState
            kind="no-data"
            subject="directory mappings"
            description="No directory group role mappings are configured."
          />
        ) : (
          <div className="flex flex-col gap-4">
            {plan.mappings.map((mapping) => {
              const key = mappingKey(
                mapping.connectionId,
                mapping.externalGroupId,
              )
              const scope = draftScopes[key] ?? mapping.proposedScope
              const selectedGroupIds =
                scope.kind === 'groups' ? scope.deviceGroupIds : []
              const label = mapping.displayName
                ? `${mapping.displayName} (${mapping.externalGroupId})`
                : mapping.externalGroupId
              return (
                <div
                  key={key}
                  className="flex flex-col gap-3 border border-border p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="m-0 text-md font-semibold text-ink">
                      {label}
                    </p>
                    <div className={accessActionsClassName}>
                      <Badge variant="outline">Role: {mapping.role}</Badge>
                      {mapping.needsDecision ? (
                        <Badge variant="secondary">
                          Decision required in A
                        </Badge>
                      ) : (
                        <Badge variant="outline">Default fleet-wide</Badge>
                      )}
                      {mapping.mustSplit ? (
                        <Badge variant="destructive">Must split group</Badge>
                      ) : null}
                    </div>
                  </div>
                  {mapping.splitReasons.length > 0 ? (
                    <ul className="m-0 list-disc pl-5 text-sm text-status-fail">
                      {mapping.splitReasons.map((reason) => (
                        <li key={reason}>{describeSplitReason(reason)}</li>
                      ))}
                    </ul>
                  ) : null}
                  {mapping.affectedMembers.length > 0 ? (
                    <ul className="m-0 list-disc pl-5 text-sm text-ink-muted">
                      {mapping.affectedMembers.map((member) => (
                        <li key={member.userId}>
                          {personHeading(member)} -{' '}
                          {member.limited
                            ? formatGroupList(member.deviceGroupIds, groupNames)
                            : 'Fleet-wide'}
                          {member.protectedOwner
                            ? ' (protected Owner blocker)'
                            : ''}
                          {member.conflicting ? ' (conflicting member)' : ''}
                        </li>
                      ))}
                    </ul>
                  ) : null}
                  <div className="flex flex-wrap items-center gap-3">
                    <label
                      htmlFor={`scope-mode-${key}`}
                      className="text-sm font-medium text-ink"
                    >
                      Planned scope
                    </label>
                    <NativeSelect
                      id={`scope-mode-${key}`}
                      aria-label={`Planned scope for ${label}`}
                      value={scope.kind}
                      disabled={busy}
                      onChange={(event) => {
                        const mode = event.target.value
                        if (mode === 'fleet') {
                          setMappingScope(mapping, { kind: 'fleet' })
                        } else {
                          setMappingScope(mapping, {
                            kind: 'groups',
                            deviceGroupIds: selectedGroupIds,
                          })
                        }
                      }}
                    >
                      <NativeSelectOption value="fleet">
                        Fleet-wide (all devices)
                      </NativeSelectOption>
                      <NativeSelectOption value="groups">
                        Specific device groups
                      </NativeSelectOption>
                    </NativeSelect>
                  </div>
                  {scope.kind === 'groups' ? (
                    <div className="flex flex-wrap gap-3 pt-1">
                      {eligibleGroups.length === 0 ? (
                        <p className={accessCopyClassName}>
                          No eligible device groups exist. An empty group limit
                          covers zero devices.
                        </p>
                      ) : (
                        eligibleGroups.map((group) => {
                          const checked = selectedGroupIds.includes(group.id)
                          return (
                            <label
                              key={group.id}
                              className="flex items-center gap-2 text-sm text-ink"
                            >
                              <Checkbox
                                checked={checked}
                                disabled={busy}
                                onCheckedChange={() =>
                                  toggleMappingGroup(mapping, group.id)
                                }
                              />
                              <span>{group.name}</span>
                            </label>
                          )
                        })
                      )}
                    </div>
                  ) : null}
                </div>
              )
            })}
          </div>
        )}
        <div className={accessActionsClassName}>
          <Button
            type="button"
            disabled={busy || !plan.readyToConfirm}
            onClick={() => void confirmPlan()}
          >
            {busy ? 'Confirming…' : 'Confirm upgrade plan'}
          </Button>
        </div>
      </AccessSection>

      <ConfirmWithBlastRadius
        open={pendingAction !== null}
        title={
          pendingAction?.kind === 'grant-fleet'
            ? 'Grant fleet-wide access'
            : `Replace with ${plan.limitedAdministrator.name}`
        }
        actionLabel={
          pendingAction?.kind === 'grant-fleet'
            ? 'Grant fleet-wide access'
            : `Replace with ${plan.limitedAdministrator.name}`
        }
        object={{
          kind: 'Person',
          name: pendingAction ? personHeading(pendingAction.person) : '',
        }}
        blastRadius={
          pendingAction?.kind === 'grant-fleet'
            ? 'Removes this person’s device-group limit and grants fleet-wide access across all devices.'
            : `Replaces this person’s role with ${plan.limitedAdministrator.name} (${plan.limitedAdministrator.capabilities.length} capabilities) and keeps every assigned device group (${
                pendingAction?.person.scope.kind === 'groups'
                  ? formatGroupList(
                      pendingAction.person.scope.deviceGroupIds,
                      groupNames,
                    )
                  : 'All devices'
              }).`
        }
        impact={{
          kind: 'fleet-change',
          description:
            pendingAction?.kind === 'grant-fleet'
              ? 'New fleet-wide access takes effect immediately after confirmation. The person’s agent credentials also gain fleet-wide access.'
              : `Drops ${plan.limitedAdministrator.lostCapabilities.length} capabilities: ${plan.limitedAdministrator.lostCapabilities.map((loss) => loss.capability).join(', ')}.`,
        }}
        busy={busy}
        onCancel={() => {
          if (!busy) setPendingAction(null)
        }}
        onConfirm={() => void executePendingAdminAction()}
      />
    </div>
  )
}
