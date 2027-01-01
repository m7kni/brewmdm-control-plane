import { useLivePage } from '../../lib/use-live-page'
import { NativeSelect } from '@m7kni/ui'
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Link, useSearchParams } from 'react-router'
import {
  createOwnerApiClient,
  OwnerApiError,
  type MDMFleetEnrolment,
  type MDMFleetEnrolmentListState,
  type MDMFleetEnrolmentPage,
} from '../../admin-api'
import {
  Badge,
  Button,
  ColumnVisibilityMenu,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  Field,
  ListControls,
  ListPage,
  Table,
  Timestamp,
  useColumnVisibility,
  type TableColumn,
  type TableSort,
} from '../../components'
import { mdmEnrolmentName, secondaryName } from '../fleet/all-devices-model'
import {
  EnrolmentAPNSOutcome,
  apnsContactLabel,
  apnsContactText,
  apnsOutcomeLabel,
} from './EnrolmentAPNSObservation'
import {
  bootstrapEscrowLabels,
  correlationLabel,
  enrolmentPlatformLabel,
  enrolmentTypeLabels,
  sortEnrolments,
  supervisionLabel,
  type EnrolmentSortKey,
} from './enrolment-list-model'

const ownerApi = createOwnerApiClient()

// The closed set the list route accepts. Each state except All is the state a
// listed enrolment reports, so the filter never promises what the row denies.
const stateOptions: readonly {
  readonly value: MDMFleetEnrolmentListState
  readonly label: string
}[] = [
  { value: 'active', label: 'Active' },
  { value: 'disabled', label: 'Disabled' },
  { value: 'checked-out', label: 'Checked out' },
  { value: 'retired', label: 'Retired' },
  { value: 'all', label: 'All states' },
]

function parseListState(value: string | null): MDMFleetEnrolmentListState {
  return (
    stateOptions.find((option) => option.value === value)?.value ?? 'active'
  )
}

const stateLabels: Readonly<Record<MDMFleetEnrolment['state'], string>> = {
  active: 'Active',
  disabled: 'Disabled',
  'checked-out': 'Checked out',
  retired: 'Retired',
}

const stateTones: Readonly<
  Record<MDMFleetEnrolment['state'], 'success' | 'warn' | 'neutral'>
> = {
  active: 'success',
  disabled: 'warn',
  'checked-out': 'neutral',
  retired: 'neutral',
}

// Every fact the list reports, one column each. The device column is the row's
// link to its record; the rest can be hidden from the Columns menu.
type EnrolmentRow = MDMFleetEnrolment & { readonly apnsContact: string }

const columns: readonly TableColumn<EnrolmentRow, EnrolmentSortKey>[] = [
  {
    key: 'enrolmentId',
    header: 'Device',
    primary: true,
    sortKey: 'device',
    render: (item) => {
      const name = mdmEnrolmentName(item)
      const logical = secondaryName(name, item)
      return (
        <>
          {name}
          {logical ? (
            <>
              <br />
              <small>Logical name: {logical}</small>
            </>
          ) : null}
        </>
      )
    },
  },
  {
    key: 'serialNumber',
    header: 'Serial number',
    render: (item) => (
      <span className="ui-machine-value">
        {item.serialNumber ?? 'Not reported'}
      </span>
    ),
  },
  {
    key: 'platform',
    header: 'Platform',
    sortKey: 'platform',
    render: (item) => enrolmentPlatformLabel(item),
  },
  {
    key: 'osVersion',
    header: 'OS version',
    sortKey: 'osVersion',
    render: (item) => item.osVersion ?? 'Not reported',
  },
  {
    key: 'state',
    header: 'State',
    sortKey: 'state',
    render: (item) => (
      <Badge tone={stateTones[item.state]}>{stateLabels[item.state]}</Badge>
    ),
  },
  {
    key: 'enrolmentType',
    header: 'Enrolment type',
    render: (item) => enrolmentTypeLabels[item.enrolmentType],
  },
  {
    key: 'supervised',
    header: 'Supervised',
    render: (item) => supervisionLabel(item.supervised),
  },
  {
    key: 'ade',
    header: 'ADE',
    label: 'Automated enrolment',
    render: (item) => (item.ade ? 'Yes' : 'No'),
  },
  {
    key: 'bootstrapEscrow',
    header: 'Bootstrap token',
    render: (item) => bootstrapEscrowLabels[item.bootstrapEscrow],
  },
  {
    key: 'correlation',
    header: 'Correlation',
    render: (item) => correlationLabel(item.correlation),
  },
  {
    key: 'lastSeenAt',
    header: 'Last contact',
    sortKey: 'lastSeenAt',
    initialDirection: 'descending',
    render: (item) => (
      <Timestamp value={{ kind: 'rfc3339', value: item.lastSeenAt }} />
    ),
  },
  {
    key: 'apns',
    header: apnsOutcomeLabel,
    render: (item) => <EnrolmentAPNSOutcome apns={item.apns} />,
  },
  {
    key: 'apnsContact',
    header: apnsContactLabel,
    render: (item) => item.apnsContact,
  },
]

// stateFilter adds the state selector, kept in the URL so the choice survives
// following an enrolment and coming back. Without it the section lists active
// enrolments only, as the fleet page always has.
export function MDMFleetSection({
  stateFilter = false,
  eyebrow,
  actions,
  toolbarActions,
  overlays,
}: {
  readonly stateFilter?: boolean
  /** The page header's section line, such as the way back to Add a device. */
  readonly eyebrow?: ReactNode
  readonly actions?: ReactNode
  /** List actions that open their own surface, placed in the toolbar. */
  readonly toolbarActions?: ReactNode
  /** Drawers the toolbar actions open. */
  readonly overlays?: ReactNode
} = {}) {
  const [searchParams, setSearchParams] = useSearchParams()
  const listState = stateFilter
    ? parseListState(searchParams.get('state'))
    : 'active'
  const [page, setPage] = useState<MDMFleetEnrolmentPage | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'failed' | 'absent'>(
    'loading',
  )
  const [sort, setSort] = useState<TableSort<EnrolmentSortKey> | null>(null)
  const visibility = useColumnVisibility(columns, {
    storageKey: 'mdm-enrolments',
    defaultHiddenKeys: [
      'enrolmentType',
      'ade',
      'bootstrapEscrow',
      'apns',
      'apnsContact',
    ],
  })
  const cursorRef = useRef<string | undefined>(undefined)
  const {
    status: liveStatus,
    received,
    failed,
  } = useLivePage(
    state === 'ready',
    (options) =>
      ownerApi.getMDMEnrolments(
        { cursor: cursorRef.current, state: listState },
        options,
      ),
    setPage,
    () => {
      setPage(null)
      setState('failed')
    },
    listState,
  )
  const generation = useRef(0)
  const load = useCallback(
    async (cursor?: string) => {
      const request = ++generation.current
      setState('loading')
      try {
        const next = await ownerApi.getMDMEnrolments({
          cursor,
          state: listState,
        })
        if (request !== generation.current) return
        cursorRef.current = cursor
        received()
        setPage(next)
        setState('ready')
      } catch (error) {
        if (request === generation.current)
          setState(
            error instanceof OwnerApiError && error.status === 404
              ? 'absent'
              : 'failed',
          )
      }
    },
    [listState, received],
  )
  const invalidateRequests = useCallback(() => {
    generation.current++
  }, [])
  useEffect(() => {
    let cancelled = false
    void Promise.resolve().then(() => {
      if (!cancelled) void load()
    })
    return () => {
      cancelled = true
      invalidateRequests()
    }
  }, [load, invalidateRequests])
  const rows = useMemo(
    () =>
      sortEnrolments(page?.enrolments ?? [], sort).map((item) => ({
        ...item,
        apnsContact: apnsContactText(item.apns),
      })),
    [page, sort],
  )
  const listStateLabel =
    stateOptions.find((option) => option.value === listState)?.label ?? 'Active'
  return (
    <ListPage
      eyebrow={eyebrow}
      title="MDM-only enrolments"
      actions={actions}
      description="Device enrolments without a confirmed agent link."
      about={
        <>
          To confirm a suggested link, open the agent record under Devices &gt;
          All devices and select Compliance. The device list shows enrolments
          with selection, bulk actions and CSV. Pages reflect current enrolment
          state; concurrent changes can change membership. Sorting orders the
          rows on this page.
          {stateFilter ? (
            <p>
              Disabled, checked-out and retired enrolments are not in the active
              list. Choose one to find it and open its detail.
            </p>
          ) : null}
        </>
      }
      filters={
        stateFilter ? (
          <Field id="mdm-enrolment-state" label="Enrolment state">
            <NativeSelect
              value={listState}
              onChange={(event) => {
                const next = parseListState(event.target.value)
                setSearchParams(next === 'active' ? {} : { state: next }, {
                  replace: true,
                })
              }}
            >
              {stateOptions.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </NativeSelect>
          </Field>
        ) : undefined
      }
      toolbarActions={
        <>
          {toolbarActions}
          {stateFilter ? null : (
            <Link to="/devices/enrolment/mdm">
              MDM-only enrolments and correlation review
            </Link>
          )}
          <ListControls>
            <ColumnVisibilityMenu
              options={visibility.options}
              onChange={visibility.setVisible}
            />
            <Button
              variant="secondary"
              onClick={() => void load()}
              disabled={state === 'loading'}
            >
              Refresh MDM devices
            </Button>
          </ListControls>
        </>
      }
    >
      {failed && liveStatus && <p>{liveStatus}</p>}
      {overlays}
      <section aria-label="MDM-only devices">
        {state === 'absent' ? null : state === 'loading' ? (
          <DataLoadingState label="Loading MDM-only devices" rows={2} />
        ) : state === 'failed' ? (
          <DataErrorState
            subject="MDM-only devices"
            unchanged="No current MDM list is available."
            action={
              <Button onClick={() => void load()}>Retry MDM devices</Button>
            }
          />
        ) : page?.enrolments.length === 0 ? (
          <DataEmptyState
            kind="no-data"
            subject="MDM-only devices"
            description={
              listState === 'all'
                ? 'No MDM-only device enrolments are available.'
                : `No ${listStateLabel.toLowerCase()} MDM-only device enrolments are available.`
            }
          />
        ) : (
          <div className="mdm-enrolments-table">
            <Table
              caption="MDM-only device enrolments"
              columns={visibility.columns}
              rows={rows}
              rowKey={(item) => item.enrolmentId}
              rowHref={(item) =>
                `/devices/enrolments/${encodeURIComponent(item.enrolmentId)}`
              }
              sort={sort}
              onSortChange={setSort}
              stickyHeader
              layout="cards"
            />
          </div>
        )}
        {state === 'ready' &&
          page?.nextCursor !== null &&
          page?.nextCursor !== undefined && (
            <Button
              variant="secondary"
              onClick={() => void load(page.nextCursor!)}
            >
              Next MDM page
            </Button>
          )}
      </section>
      {!failed && liveStatus && <p>{liveStatus}</p>}
    </ListPage>
  )
}
