import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  EmptyState,
  Field,
  FilterBar,
  IdentifierCopy,
  ListPage,
  Panel,
  QueryBoundary,
  RefreshButton,
  StatusWord,
  Table,
  Timestamp,
  type StatusWordStatus,
  type TableSort,
} from '../../components'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import { VersionLockAuthor } from './VersionLockAuthor'
import { VersionLockCompare } from './VersionLockCompare'
import { VersionLockGroupLockDialog } from './VersionLockGroupLock'
import {
  createVersionLockApi,
  type DriftStatus,
  type VersionLockDrift,
  type VersionLockGroupLock,
  type VersionLockPage as VersionLockResult,
} from './version-lock-api'

// A lock row carries no data under the action column's key; the column exists
// only for a person who may change a lock.
type GroupLockRow = VersionLockGroupLock & { readonly action?: undefined }

// One status per row. Only an exact match is OK: an unproven row carries no
// verdict at all, so missing evidence is never drawn as agreement.
export function driftStatus(status: DriftStatus): StatusWordStatus {
  switch (status) {
    case 'exact':
      return 'ok'
    case 'missing':
    case 'different':
      return 'fail'
    case 'unexpected':
      return 'warn'
    case 'unproven':
      return 'info'
  }
}

// VersionLocksPage presents assignment receipts and inventory drift as separate
// facts. It intentionally contains no enforcement action.
export function VersionLocksPage() {
  const { state, reload } = useConsoleQuery<VersionLockResult>({
    key: 'version-locks',
    load: () => createVersionLockApi().page(),
    missing: 'The latest version-lock visibility',
    count: (page) =>
      page.manifests.length +
      page.groupLocks.length +
      page.assignments.length +
      page.drift.length,
  })
  const session = useCapabilities()
  const mayAuthor = session.hasCapability('brewfiles.manage')
  const mayLock = session.hasCapability('policy.activate')
  // The group being locked: '' opens the dialog with no group chosen.
  const [locking, setLocking] = useState<string | null>(null)
  const [lockSaved, setLockSaved] = useState<boolean | null>(null)
  const [parameters, setParameters] = useSearchParams()
  const query = parameters.get('search') ?? ''
  const [queryDraft, writeQuery] = useAddressDraft(query)
  const formula = parameters.get('formula') ?? ''
  const clearFormula = () =>
    setParameters(
      (current) => {
        const next = new URLSearchParams(current)
        next.delete('formula')
        return next
      },
      { replace: true, preventScrollReset: true },
    )
  const clearFilters = () =>
    setParameters(
      (current) => {
        const next = new URLSearchParams(current)
        next.delete('search')
        next.delete('formula')
        return next
      },
      { replace: true, preventScrollReset: true },
    )
  const setQuery = (value: string) =>
    setParameters(
      (current) => {
        const next = new URLSearchParams(current)
        if (value === '') next.delete('search')
        else next.set('search', value)
        return next
      },
      { replace: true, preventScrollReset: true, ...writeQuery(value) },
    )
  const search = query.trim().toLowerCase()
  const changeLock = mayLock
    ? (groupId: string) => setLocking(groupId)
    : undefined
  const [compareOpen, setCompareOpen] = useState(false)
  const [saved, setSaved] = useState(false)
  const canCompare =
    (state.status === 'ready' || state.status === 'partial') &&
    state.data.manifests.length > 0
  const ready = state.status === 'ready' || state.status === 'partial'
  const refreshing =
    state.status === 'loading' ||
    ((state.status === 'ready' || state.status === 'partial') &&
      state.refreshing)
  return (
    <ListPage
      eyebrow="Software"
      title="Version locks"
      description="Signed advisory desired state and the inventory evidence observed against it."
      about={
        <p>
          Generating a manifest does not change device policy. Manifests,
          assignments and observed drift are shown separately.
        </p>
      }
      actions={<RefreshButton disabled={refreshing} onClick={reload} />}
      filters={
        <FilterBar
          label="Version lock list controls"
          activeFilters={[
            ...(search === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${query.trim()}`,
                    onRemove: () => setQuery(''),
                  },
                ]),
            ...(formula === ''
              ? []
              : [
                  {
                    key: 'formula',
                    label: `Drift for formula: ${formula}`,
                    onRemove: clearFormula,
                  },
                ]),
          ]}
          onClear={search === '' && formula === '' ? undefined : clearFilters}
        >
          <Field id="version-lock-search" label="Search version locks">
            <input
              type="search"
              value={queryDraft}
              onChange={(event) => setQuery(event.currentTarget.value)}
            />
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          <Button
            variant="secondary"
            disabled={!canCompare}
            onClick={() => setCompareOpen(true)}
          >
            Compare manifests
          </Button>
          {mayLock && (
            <Button
              variant="secondary"
              disabled={!canCompare}
              onClick={() => setLocking('')}
            >
              Lock a group
            </Button>
          )}
        </>
      }
      create={
        mayAuthor
          ? {
              label: 'Generate a manifest',
              dialog: ({ open, close }) =>
                open && (
                  <VersionLockAuthor
                    onClose={close}
                    onAuthor={() => {
                      close()
                      setSaved(true)
                      reload()
                    }}
                  />
                ),
            }
          : undefined
      }
    >
      {saved && (
        <p role="status">Manifest saved. No device policy was changed.</p>
      )}
      {lockSaved !== null && (
        <p role="status">
          {lockSaved
            ? 'Group lock saved. Drift now compares the group against it. No device policy was changed.'
            : 'The group already had this lock. Nothing changed.'}
        </p>
      )}
      <QueryBoundary
        state={state}
        subject="version-lock visibility"
        capability="fleet.read"
        onRetry={reload}
        empty={{ when: () => false, view: null }}
      >
        {(page) => (
          <>
            <VersionLockSections
              page={page}
              canOpenGroups={consoleLinkVisible('fleet-group-detail', session)}
              query={search}
              formula={formula}
              onChangeLock={changeLock}
            />
            {ready && locking !== null && (
              <VersionLockGroupLockDialog
                manifests={page.manifests}
                groupLocks={page.groupLocks}
                initialGroupId={locking}
                onClose={() => setLocking(null)}
                onSaved={(changed) => {
                  setLocking(null)
                  setLockSaved(changed)
                  reload()
                }}
              />
            )}
            <VersionLockCompare
              open={compareOpen}
              onClose={() => setCompareOpen(false)}
              manifests={page.manifests}
            />
          </>
        )}
      </QueryBoundary>
    </ListPage>
  )
}

// The three collections keep their own empty explanations: each one is empty
// for a different reason, and none of them implies the others.
function NoMatch() {
  return (
    <EmptyState
      title="No row matches this search"
      description="Clear the search to see every row."
    />
  )
}

const matches = (needle: string, ...fields: readonly (string | null)[]) =>
  needle === '' || fields.join(' ').toLowerCase().includes(needle)

function DeviceInventoryLink({ endpointId }: { readonly endpointId: string }) {
  return (
    <>
      <IdentifierCopy value={endpointId} label="device ID" />{' '}
      <Link
        to={`/devices/${encodeURIComponent(endpointId)}?tab=software`}
        aria-label={`View inventory for device ${endpointId}`}
      >
        View inventory
      </Link>
    </>
  )
}

// Where a drift row's compared manifest came from, in words.
export function driftSource(
  item: VersionLockDrift,
  groupLocks: readonly VersionLockGroupLock[],
): string {
  if (item.effectiveRevision !== null)
    return `Signed revision ${item.effectiveRevision}`
  const group = groupLocks.find((lock) => lock.groupId === item.groupId)
  return `Group lock: ${group?.groupName ?? item.groupId ?? 'unknown group'} (not yet delivered)`
}

export function VersionLockSections({
  page: full,
  query = '',
  formula = '',
  canOpenGroups = false,
  onChangeLock,
}: {
  readonly page: VersionLockResult
  /** Lower-case search text; the empty string keeps every row. */
  readonly query?: string
  /** Exact reported formula identity, applied only to drift. */
  readonly formula?: string
  readonly canOpenGroups?: boolean
  /** Opens the lock dialog for a group; absent without policy.activate. */
  readonly onChangeLock?: (groupId: string) => void
}) {
  const [manifestSort, setManifestSort] = useState<TableSort<
    'snapshotId' | 'createdAt'
  > | null>(null)
  const manifests = full.manifests.filter((item) =>
    matches(query, item.manifestDigest, item.snapshotId),
  )
  if (manifestSort !== null) {
    const { key, direction } = manifestSort
    manifests.sort((left, right) => {
      const order =
        key === 'createdAt'
          ? Date.parse(left.createdAt) - Date.parse(right.createdAt)
          : left.snapshotId.localeCompare(right.snapshotId)
      return direction === 'ascending' ? order : -order
    })
  }
  const page: VersionLockResult = {
    ...full,
    manifests,
    groupLocks: full.groupLocks.filter((item) =>
      matches(
        query,
        item.groupName,
        item.groupId,
        item.manifestDigest,
        item.snapshotId,
      ),
    ),
    assignments: full.assignments.filter((item) =>
      matches(query, item.endpointId, item.manifestDigest, item.snapshotId),
    ),
    drift: full.drift.filter(
      (item) =>
        (formula === '' || item.identity === formula) &&
        matches(
          query,
          item.endpointId,
          item.identity,
          item.manifestDigest,
          item.status,
        ),
    ),
  }
  const assignmentsByEndpoint = new Map(
    page.assignments.map((assignment) => [assignment.endpointId, assignment]),
  )
  return (
    <>
      <Panel>
        {full.manifests.length > 0 && page.manifests.length === 0 ? (
          <NoMatch />
        ) : page.manifests.length === 0 ? (
          <EmptyState
            title="No manifests"
            description="No advisory manifest has been generated yet."
          />
        ) : (
          <Table
            caption="Immutable advisory version-lock manifests"
            columns={[
              {
                key: 'snapshotId',
                header: 'Snapshot',
                primary: true,
                sortKey: 'snapshotId',
                render: (item) => item.snapshotId,
              },
              {
                key: 'manifestDigest',
                header: 'Manifest',
                render: (item) => (
                  <IdentifierCopy
                    value={item.manifestDigest}
                    label="manifest digest"
                  />
                ),
              },
              {
                key: 'createdAt',
                header: 'Created',
                sortKey: 'createdAt',
                render: (item) => (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: item.createdAt }}
                  />
                ),
              },
            ]}
            rows={manifests}
            rowKey={(item) => item.manifestId}
            sort={manifestSort}
            onSortChange={setManifestSort}
            layout="cards"
          />
        )}
      </Panel>
      <Panel>
        <p>
          A group lock compares every device in the group's current membership
          against one manifest. It is advisory: devices do not receive it yet,
          and it changes no device policy. A device in two groups locked to
          different manifests is a conflict and is compared against neither.
        </p>
        {full.groupLocks.length > 0 && page.groupLocks.length === 0 ? (
          <NoMatch />
        ) : page.groupLocks.length === 0 ? (
          <EmptyState
            title="No group locks"
            description="No device group is locked to a manifest yet."
          />
        ) : (
          <Table
            caption="Device group version locks"
            columns={[
              {
                key: 'groupName',
                header: 'Group',
                primary: true,
                render: (item) =>
                  canOpenGroups ? (
                    <Link
                      to={consoleHref('fleet-group-detail', {
                        groupId: item.groupId,
                      })}
                    >
                      {item.groupName}
                    </Link>
                  ) : (
                    item.groupName
                  ),
              },
              {
                key: 'manifestDigest',
                header: 'Manifest',
                render: (item) =>
                  item.manifestDigest === null ? (
                    'Withdrawn'
                  ) : (
                    <>
                      <IdentifierCopy
                        value={item.manifestDigest}
                        label="manifest digest"
                      />{' '}
                      · {item.snapshotId}
                      {item.sourceStale && (
                        <StatusWord
                          status="warn"
                          note="The manifest's Brewfile has changed since it was generated. The lock stays in place."
                        />
                      )}
                    </>
                  ),
              },
              {
                key: 'memberCount',
                header: 'Devices',
                render: (item) =>
                  item.conflictCount === 0
                    ? String(item.memberCount)
                    : `${item.memberCount} (${item.conflictCount} in conflict)`,
              },
              {
                key: 'changedAt',
                header: 'Changed',
                render: (item) => (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: item.changedAt }}
                  />
                ),
              },
              ...(onChangeLock === undefined
                ? []
                : [
                    {
                      key: 'action' as const,
                      header: 'Action',
                      render: (item: VersionLockGroupLock) => (
                        <Button
                          variant="secondary"
                          onClick={() => onChangeLock(item.groupId)}
                        >
                          Change lock
                        </Button>
                      ),
                    },
                  ]),
            ]}
            rows={page.groupLocks as readonly GroupLockRow[]}
            rowKey={(item) => item.groupId}
            layout="cards"
          />
        )}
      </Panel>
      <Panel>
        <p>
          Assignments are advisory only. An applied receipt does not prove later
          inventory is exact; exact inventory does not prove the device applied
          that revision.
        </p>
        {full.assignments.length > 0 && page.assignments.length === 0 ? (
          <NoMatch />
        ) : page.assignments.length === 0 ? (
          <EmptyState
            title="No assignments"
            description="Signed advisory assignments are selected for devices outside this console. None is available to inspect yet."
          />
        ) : (
          <Table
            caption="Current advisory version-lock assignments"
            columns={[
              {
                key: 'endpointId',
                header: 'Device',
                primary: true,
                render: (item) => (
                  <DeviceInventoryLink endpointId={item.endpointId} />
                ),
              },
              {
                key: 'manifestDigest',
                header: 'Manifest',
                render: (item) => (
                  <>
                    <IdentifierCopy
                      value={item.manifestDigest}
                      label="manifest digest"
                    />{' '}
                    · {item.snapshotId}
                  </>
                ),
              },
              {
                key: 'effectiveRevision',
                header: 'Effective revision',
                render: (item) => String(item.effectiveRevision),
              },
              {
                key: 'appliedReceiptAt',
                header: 'Applied receipt',
                render: (item) =>
                  item.appliedReceiptAt === null ? (
                    'No receipt'
                  ) : (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: item.appliedReceiptAt }}
                    />
                  ),
              },
            ]}
            rows={page.assignments}
            rowKey={(item) => `${item.endpointId}:${item.effectiveRevision}`}
            layout="cards"
          />
        )}
      </Panel>
      <Panel>
        <p>
          Inventory verdicts refer only to the manifest and source shown here: a
          signed revision, or a group lock the device has not received yet.
          Assignments and receipts above are fetched separately. This view
          reports the comparison result, not the two version numbers.
        </p>
        {formula !== '' && page.drift.length === 0 ? (
          <EmptyState
            title="No drift evidence for this formula"
            description="No returned row matches both this exact Homebrew identity and the current filters. Other formulas are not substitutes."
          />
        ) : full.drift.length > 0 && page.drift.length === 0 ? (
          <NoMatch />
        ) : page.drift.length === 0 ? (
          <EmptyState
            title="No drift evidence"
            description="Drift needs an assigned manifest and attributable current device inventory. Neither an assignment receipt nor missing inventory alone proves drift."
          />
        ) : (
          <Table
            caption="Observed version-lock drift"
            columns={[
              {
                key: 'endpointId',
                header: 'Device',
                primary: true,
                render: (item) => (
                  <DeviceInventoryLink endpointId={item.endpointId} />
                ),
              },
              {
                key: 'identity',
                header: 'Formula',
                render: (item) => (
                  <IdentifierCopy
                    value={item.identity}
                    label="formula identity"
                  />
                ),
              },
              {
                key: 'manifestDigest',
                header: 'Compared manifest',
                render: (item) => (
                  <IdentifierCopy
                    value={item.manifestDigest}
                    label="compared manifest digest"
                  />
                ),
              },
              {
                key: 'effectiveRevision',
                header: 'Compared from',
                render: (item) => driftSource(item, full.groupLocks),
              },
              {
                key: 'status',
                header: 'Observed drift',
                render: (item) => {
                  const assignment = assignmentsByEndpoint.get(item.endpointId)
                  const differs =
                    assignment !== undefined &&
                    item.effectiveRevision !== null &&
                    (assignment.effectiveRevision !== item.effectiveRevision ||
                      assignment.manifestDigest !== item.manifestDigest)
                  return (
                    <>
                      <StatusWord
                        status={driftStatus(item.status)}
                        note={`Drift: ${item.status}`}
                      />
                      {differs && (
                        <p>
                          Compared revision or manifest differs from the
                          assignment shown above.
                        </p>
                      )}
                    </>
                  )
                },
              },
              {
                key: 'observationId',
                header: 'Inventory observation',
                render: (item) =>
                  item.observationId === null ? (
                    'No observation'
                  ) : (
                    <IdentifierCopy
                      value={item.observationId}
                      label="inventory observation ID"
                    />
                  ),
              },
              {
                key: 'collectedAt',
                header: 'Inventory collected',
                render: (item) =>
                  item.collectedAt === null ? (
                    'Not available'
                  ) : (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: item.collectedAt }}
                    />
                  ),
              },
            ]}
            rows={page.drift}
            rowKey={(item) => `${item.endpointId}:${item.identity}`}
            layout="cards"
          />
        )}
      </Panel>
    </>
  )
}
