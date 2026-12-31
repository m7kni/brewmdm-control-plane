import { useEffect, useMemo, useState } from 'react'
import { Link, useLocation } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  Field,
  FactList,
  FilterBar,
  IdentifierCopy,
  ListPage,
  PageHeader,
  QueryBoundary,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { useConsoleQuery } from '../../lib/use-console-query'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  declarationEvidencePath,
  listMDMDeclarations,
  type MDMDeclarations,
} from './mdm-declarations-api'

import { ProductivityBuilder } from './ProductivityBuilder'
import { AssignedGroups } from '../library-assignments/AssignedGroups'
import {
  useAssignedGroups,
  type AssignedGroupsState,
} from '../library-assignments/use-assigned-groups'
import { readLibrary, type Library } from '../mdm-configuration/builder-client'
import {
  detailPath,
  deploymentText,
} from '../mdm-configuration/library-presentation'

function ReadTime({ value }: { readonly value: string | null }) {
  return value === null ? (
    <>Unavailable</>
  ) : (
    <Timestamp value={{ kind: 'rfc3339', value }} />
  )
}

type Declaration = MDMDeclarations['items'][number]
// The table's non-data columns need keys of their own.
type Row = Declaration & {
  readonly groups: null
  readonly deployment: null
  readonly libraryItem: null
  readonly details: null
}

type SortKey = 'identifier' | 'class' | 'type' | 'origin' | 'configuredAt'

function sortValue(item: Declaration, key: SortKey) {
  return item[key] ?? ''
}

function matches(item: Declaration, query: string) {
  const needle = query.trim().toLowerCase()
  return (
    needle === '' ||
    [item.identifier, item.class, item.type, item.origin].some((value) =>
      value.toLowerCase().includes(needle),
    )
  )
}

function channelsText(item: Declaration): string {
  const count = `${item.assignments.length} assigned ${
    item.assignments.length === 1 ? 'channel' : 'channels'
  }`
  return item.assignmentsStatus === 'partial'
    ? `${count} (partial list)`
    : count
}

// Everything the old per-declaration panel showed, now in the row drawer.
export function DeclarationDetails({
  item,
  groups,
  library,
}: {
  readonly item: Declaration
  readonly groups?: AssignedGroupsState
  readonly library?: Library | null
}) {
  const { pathname, search } = useLocation()
  const returnContext = { returnTo: `${pathname}${search}` }
  return (
    <>
      <FactList
        label={`${item.identifier} facts`}
        items={[
          {
            label: 'Declaration ID',
            value: <IdentifierCopy value={item.id} label="declaration ID" />,
          },
          { label: 'Class', value: item.class },
          { label: 'Type', value: item.type },
          { label: 'Configured origin', value: item.origin },
          {
            label: 'Current revision',
            value: item.revisionId ?? 'Unavailable',
          },
          {
            label: 'Configured at',
            value: <ReadTime value={item.configuredAt} />,
          },
          {
            label: 'Assigned groups',
            value:
              groups === undefined ? (
                'Unavailable'
              ) : (
                <AssignedGroups state={groups} sourceId={item.id} />
              ),
          },
          {
            label: 'Deployment',
            value: deploymentFor(library, item.id),
          },
          {
            label: 'Library item',
            value: (
              <Link to={detailPath({ kind: 'declaration', id: item.id })}>
                Edit assignment for {item.identifier}
              </Link>
            ),
          },
        ]}
      />
      <h3>Assigned channels and device evidence</h3>
      <p>
        Assignment is configured intent. Report times below come from
        device-channel status ingestion; they do not prove this declaration was
        sent, active or valid. Device evidence compares sent and reported tokens
        separately.
      </p>
      {item.assignmentsStatus === 'partial' ? (
        <p role="status">
          Partial assignment list: additional channels are not shown.
        </p>
      ) : null}
      {item.assignmentsStatus === 'empty' ? (
        <p>No assigned channels.</p>
      ) : (
        <ul>
          {item.assignments.map((assignment) => (
            <li key={assignment.enrolmentId}>
              <h4>
                {assignment.channel === 'device' ? 'Device' : 'User'} channel ·{' '}
                {assignment.enrolmentId}
              </h4>
              <FactList
                label={`${assignment.enrolmentId} observations`}
                items={[
                  {
                    label: 'Assigned at',
                    value: <ReadTime value={assignment.assignedAt} />,
                  },
                  {
                    label: 'Observation provenance',
                    value: `MDM ${assignment.channel}-channel status report`,
                  },
                  {
                    label: 'Latest report received',
                    value: <ReadTime value={assignment.lastReportAt} />,
                  },
                  {
                    label: 'Latest full report received',
                    value: <ReadTime value={assignment.lastFullReportAt} />,
                  },
                ]}
              />
              {assignment.observationStatus === 'unavailable' ? (
                <p>
                  Device observations unavailable: no accepted status report for
                  this channel.
                </p>
              ) : assignment.lastFullReportAt === null ? (
                <p>
                  Partial observations: no full status report has been received.
                </p>
              ) : (
                <p>
                  Report freshness is shown by receipt times, not inferred from
                  the configured revision. A full report is not proof of
                  declaration application.
                </p>
              )}
              {assignment.manifestRecomputeFailedAt !== null ? (
                <p role="status">
                  An unresolved manifest evaluation was recorded at{' '}
                  <ReadTime value={assignment.manifestRecomputeFailedAt} />.
                  Open the device declarations tab for the outcome, if known.
                </p>
              ) : null}
              {assignment.evidenceDeviceId === null ? (
                <>
                  <p>
                    Device evidence unavailable: no unique link to an
                    agent-managed device. Assignment does not establish device
                    ownership.
                  </p>
                  <Link
                    to={deviceRecordHref(
                      'enrolment',
                      assignment.enrolmentId,
                      'configuration',
                      { ...returnContext, section: 'declarations' },
                    )}
                  >
                    Open the enrolment record for {assignment.enrolmentId}
                  </Link>
                </>
              ) : (
                <Link
                  to={declarationEvidencePath(
                    assignment.evidenceDeviceId,
                    returnContext,
                  )}
                >
                  View device declaration evidence for {assignment.enrolmentId}{' '}
                  (select the {assignment.channel} channel)
                </Link>
              )}
            </li>
          ))}
        </ul>
      )}
    </>
  )
}

export function MDMDeclarationsView({
  result,
  groups,
  library,
  query = '',
}: {
  readonly result: MDMDeclarations
  readonly groups?: AssignedGroupsState
  // The library read carries each declaration's deployed, pending and failed
  // counts; null means it could not be read.
  readonly library?: Library | null
  readonly query?: string
}) {
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [sort, setSort] = useState<TableSort<SortKey>>({
    key: 'identifier',
    direction: 'ascending',
  })
  const rows = useMemo(
    () =>
      result.items
        .filter((item) => matches(item, query))
        .map((item): Row => ({
          ...item,
          groups: null,
          deployment: null,
          libraryItem: null,
          details: null,
        }))
        .sort((left, right) => {
          const compared = sortValue(left, sort.key).localeCompare(
            sortValue(right, sort.key),
          )
          return sort.direction === 'ascending' ? compared : -compared
        }),
    [result.items, query, sort],
  )
  const selected = result.items.find((item) => item.id === selectedId)
  const columns: readonly TableColumn<Row, SortKey>[] = [
    {
      key: 'identifier',
      header: 'Declaration',
      sortKey: 'identifier',
      primary: true,
      render: (item) => item.identifier,
    },
    { key: 'class', header: 'Class', sortKey: 'class', render: (i) => i.class },
    { key: 'type', header: 'Type', sortKey: 'type', render: (i) => i.type },
    {
      key: 'origin',
      header: 'Configured origin',
      sortKey: 'origin',
      render: (i) => i.origin,
    },
    {
      key: 'configuredAt',
      header: 'Configured at',
      sortKey: 'configuredAt',
      render: (i) => <ReadTime value={i.configuredAt} />,
    },
    {
      key: 'assignments',
      header: 'Assigned channels',
      render: (i) => channelsText(i),
    },
    {
      key: 'groups',
      header: 'Assigned groups',
      render: (i) =>
        groups === undefined ? (
          'Unavailable'
        ) : (
          <AssignedGroups state={groups} sourceId={i.id} />
        ),
    },
    {
      key: 'deployment',
      header: 'Deployment',
      render: (i) => deploymentFor(library, i.id),
    },
    {
      key: 'libraryItem',
      header: 'Library item',
      hideable: false,
      render: (i) => (
        <Link to={detailPath({ kind: 'declaration', id: i.id })}>
          Edit assignment for {i.identifier}
        </Link>
      ),
    },
    {
      key: 'details',
      header: 'Details',
      hideable: false,
      render: (i) => (
        <Button variant="secondary" onClick={() => setSelectedId(i.id)}>
          View details<span className="sr-only"> for {i.identifier}</span>
        </Button>
      ),
    },
  ]
  return (
    <>
      <p>
        Read at <ReadTime value={result.readAt} />. This is configured intent,
        not a claim that a device applied a declaration.
      </p>
      {result.status === 'partial' ? (
        <p role="status">
          Partial collection: the configured list or an assignment list was
          truncated, or a current revision is unavailable.
        </p>
      ) : null}
      {result.status === 'empty' ? (
        <p>No declarations configured.</p>
      ) : (
        <Table
          caption="Declarations"
          columns={columns}
          rows={rows}
          rowKey={(item) => item.id}
          sort={sort}
          onSortChange={setSort}
          layout="cards"
          empty="No declaration matches the search."
        />
      )}
      {selected ? (
        <CreateDrawer
          open
          title={`Declaration ${selected.identifier}`}
          onClose={() => setSelectedId(null)}
        >
          <DeclarationDetails
            item={selected}
            groups={groups}
            library={library}
          />
        </CreateDrawer>
      ) : null}
    </>
  )
}

// A browser session's identity object becomes a stable key, so a changed
// session never renders the preceding session's declarations.
const sessionKeys = new WeakMap<object, string>()
function sessionKey(identity: object): string {
  let key = sessionKeys.get(identity)
  if (key === undefined) {
    key = `session-${crypto.randomUUID()}`
    sessionKeys.set(identity, key)
  }
  return key
}

export function MDMDeclarationsPage() {
  const { hasCapability } = useCapabilities()
  if (!hasCapability('fleet.read'))
    return (
      <div className="console-page">
        <PageHeader eyebrow="Library" title="MDM declarations" />
        <p role="alert">This session is not permitted to read declarations.</p>
      </div>
    )
  return <DeclarationsRead />
}

function deploymentFor(
  library: Library | null | undefined,
  id: string,
): string {
  const item = library?.items.find((candidate) => candidate.id === id)
  return item === undefined ? 'Unavailable' : deploymentText(item)
}

function useLibraryRead() {
  const [library, setLibrary] = useState<Library | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    readLibrary(controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setLibrary(value)
      })
      .catch(() => {
        if (!controller.signal.aborted) setLibrary(null)
      })
    return () => controller.abort()
  }, [])
  return library
}

function DeclarationsRead() {
  const { sessionIdentity } = useCapabilities()
  const { state: groups } = useAssignedGroups()
  const library = useLibraryRead()
  const [query, setQuery] = useState('')
  const [builderError, setBuilderError] = useState('')
  const { state, reload } = useConsoleQuery({
    key: sessionKey(sessionIdentity),
    load: listMDMDeclarations,
    missing: 'The latest declarations',
    // A kept empty collection is not data worth showing beside a failure.
    count: (result) => result.items.length,
  })
  const working =
    state.status === 'loading' ||
    ((state.status === 'ready' || state.status === 'partial') &&
      state.refreshing)
  const configured =
    state.status === 'ready' || state.status === 'partial' ? state.data : null
  return (
    <ListPage
      eyebrow="Library"
      title="MDM declarations"
      description="Configured declarations across this installation. Device observations retain their own provenance and freshness."
      actions={
        <Button
          variant="secondary"
          disabled={working}
          disabledReason={
            working ? 'Wait for the current read to finish.' : undefined
          }
          onClick={reload}
        >
          Refresh declarations
        </Button>
      }
      filters={
        <FilterBar
          label="Declaration list controls"
          activeFilters={
            query.trim() === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${query.trim()}`,
                    onRemove: () => setQuery(''),
                  },
                ]
          }
          onClear={query.trim() === '' ? undefined : () => setQuery('')}
        >
          <Field id="declaration-search" label="Search declarations">
            <input
              id="declaration-search"
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </Field>
        </FilterBar>
      }
      create={{
        label: 'New configuration',
        dialog: ({ open, close }) => (
          <CreateDrawer
            open={open}
            title="Configuration builder"
            onClose={close}
          >
            <ProductivityBuilder
              configured={configured}
              onSaved={reload}
              onCatalogueError={setBuilderError}
            />
          </CreateDrawer>
        ),
      }}
    >
      {builderError === '' ? null : (
        <p role="alert">Configuration builder: {builderError}</p>
      )}
      <QueryBoundary
        state={state}
        subject="declarations"
        capability="fleet.read"
        unchanged="No empty collection has been substituted."
        onRetry={reload}
        empty={{ when: () => false, view: null }}
      >
        {(result) => (
          <MDMDeclarationsView
            result={result}
            groups={groups}
            library={library}
            query={query}
          />
        )}
      </QueryBoundary>
    </ListPage>
  )
}
