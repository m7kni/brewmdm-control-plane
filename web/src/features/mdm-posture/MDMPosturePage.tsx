import { localTimestamp } from '../../lib/timestamps'
import { Input, NativeSelect, NativeSelectOption } from '@m7kni/ui'
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  CreateDialog,
  DataRefreshState,
  FactList,
  IdentifierCopy,
  ErrorState,
  Field,
  FilterBar,
  ListPage,
  Panel,
  Skeleton,
  Table,
  type TableSort,
  Timestamp,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorIsPermission,
  consoleAPIErrorMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import {
  createDeviceGroupsAPI,
  type DeviceGroup,
} from '../fleet/device-groups-api'
import { CreateDrawer } from '../../components/create-drawer'
import {
  complianceSelectionParameter,
  postureOutcome,
} from '../compliance/compliance-model'
import { consoleLinkVisible } from '../../lib/console-links'
import { settingHref } from '../runtime-settings/runtime-settings-model'
import {
  latestExpiryDate,
  remediationStatusInfo,
  RuleEvidenceDetails,
} from './MDMPostureDevicePage'
import {
  mdmEnrolmentName,
  secondaryName,
  timestampSortKey,
} from '../fleet/all-devices-model'
import * as api from './posture-api'
import {
  decidingRule,
  deviceExceptionsAnchor,
  groupExceptionsAnchor,
  periodText,
  platformDelayIsUnset,
  platformLabel,
  posturePath,
  postureResultAnchor,
  postureRuleAnchor,
  policyRuleLabel,
  ruleLabel,
  ruleStateLabels,
  ruleStatusText,
  stateLabels,
  updateDelayAnchor,
  updateDelayHref,
  updateDelayPlatform,
  type UpdateDelayPlatform,
  verdictLabel,
  verdictReasonText,
  verdictTone,
} from './presentation'

type Notice = { readonly tone: 'info' | 'error'; readonly text: string }

// delayFromDraft reads the typed delay: a whole number of days from 0 through
// the server's bound, and nothing else. Anything else is refused here, before
// the server would refuse it.
export function delayFromDraft(draft: string, maximum: number): number | null {
  if (!/^\d{1,9}$/u.test(draft)) return null
  const days = Number(draft)
  return days <= maximum ? days : null
}

function failureText(error: unknown): string {
  return error instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(error)
    : 'the request failed.'
}

export function MDMPosturePage() {
  const { hasCapability, sessionIdentity } = useCapabilities()
  const [scope, setScope] = useState({ identity: sessionIdentity, key: 0 })
  if (scope.identity !== sessionIdentity) {
    setScope({ identity: sessionIdentity, key: scope.key + 1 })
  }
  const mayRead = hasCapability('fleet.read')
  return (
    <MDMPostureSessionPage key={`${scope.key}:${mayRead}`} mayRead={mayRead} />
  )
}

// A server page can hold more devices than a table page. Keep each
// response together so a short page never skips part of the next one.
function tablePages(fleet: api.Fleet) {
  const pages: api.Fleet[] = []
  for (
    let start = 0;
    start < fleet.devices.length;
    start += api.posturePageSize
  ) {
    pages.push({
      ...fleet,
      devices: fleet.devices.slice(start, start + api.posturePageSize),
    })
  }
  return pages.length ? pages : [fleet]
}

function MDMPostureSessionPage({ mayRead }: { readonly mayRead: boolean }) {
  const { pathname, search, hash } = useLocation()
  const location = `${pathname}${search}`
  const showManagement =
    hash.startsWith('#posture-rule-') ||
    hash.startsWith(`#${groupExceptionsAnchor}`) ||
    hash === `#${updateDelayAnchor('ios')}` ||
    hash === `#${updateDelayAnchor('macos')}`
  const session = useCapabilities()
  const { hasCapability, hasFleetCapability } = session
  const mayReadFleetReport = mayRead && hasCapability('reports.read')
  const mayManage = hasCapability('identity.manage')
  const mayManageUpdateDelay = hasFleetCapability('operations.create')
  const mayReadSettings = hasCapability('governance.read')
  const view = usePostureListView()
  const whole =
    view.query.trim() !== '' || view.state !== '' || view.sort !== null
  const [pages, setPages] = useState<api.Fleet[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [pageIndex, setPageIndex] = useState(0)
  const generation = useRef(0)
  const fleet =
    whole && (nextCursor !== null || pages.length > 1)
      ? null
      : (pages[pageIndex] ?? null)
  const [loading, setLoading] = useState(true)
  const [failure, setFailure] = useState<'unavailable' | 'denied' | null>(null)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<Notice | null>(null)
  const [listEpoch, setListEpoch] = useState(0)
  const active = useRef(false)

  const load = useCallback(
    async (previous?: { cursor: string; first: api.Fleet }) => {
      if (!active.current) return
      const attempt = ++generation.current
      const current = () => active.current && generation.current === attempt
      setLoading(true)
      try {
        const next = whole
          ? { fleet: await api.loadFleet(), nextCursor: null }
          : await api.loadPosturePage(previous)
        if (!current()) return
        const incoming = whole ? [next.fleet] : tablePages(next.fleet)
        setPages((old) =>
          previous === undefined ? incoming : [...old, ...incoming],
        )
        setPageIndex((index) => (previous === undefined ? 0 : index + 1))
        setNextCursor(next.nextCursor)
        setFailure(null)
      } catch (error) {
        if (!current()) return
        const classified = toConsoleAPIError(error)
        if (classified !== null && consoleAPIErrorIsPermission(classified)) {
          // A refusal retires the old read and everything that acts on it.
          // A later failed retry cannot restore those rows or actions.
          setPages([])
          setPageIndex(0)
          setNextCursor(null)
          setNotice(null)
          setListEpoch((epoch) => epoch + 1)
          setFailure('denied')
        } else {
          setFailure('unavailable')
        }
      } finally {
        if (current()) setLoading(false)
      }
    },
    [whole],
  )
  async function toggle(policy: api.Policy, rule: api.Rule) {
    const switchingOff = !rule.switchedOff
    setBusy(true)
    setNotice(null)
    try {
      await api.setRuleSwitch(policy.id, rule.id, switchingOff)
      setNotice({
        tone: 'info',
        text: `${ruleLabel(rule.id)} switched ${switchingOff ? 'off' : 'on'} for every ${platformLabel(policy.platform)} device.`,
      })
      await load()
    } catch (error) {
      setNotice({
        tone: 'error',
        text: `${ruleLabel(rule.id)} was not switched ${switchingOff ? 'off' : 'on'}: ${failureText(error)}`,
      })
    } finally {
      setBusy(false)
    }
  }
  async function grantCohort(
    group: DeviceGroup,
    groupRevision: number,
    policy: api.Policy,
    ruleId: string,
    expiresAt: string,
  ): Promise<string | null> {
    setBusy(true)
    setNotice(null)
    try {
      await api.grantCohortException(
        group.id,
        groupRevision,
        policy.id,
        ruleId,
        expiresAt,
      )
      setNotice({
        tone: 'info',
        text: `${policyRuleLabel(policy, ruleId)} set aside for every ${platformLabel(policy.platform)} device in ${group.name} until ${localTimestamp(expiresAt)}.`,
      })
      await load()
      return null
    } catch (error) {
      // The dialog stays open and shows this beside the fields.
      return `The device group exception was not granted: ${failureText(error)}`
    } finally {
      setBusy(false)
    }
  }
  async function revokeCohort(exception: api.CohortExceptionRecord) {
    setBusy(true)
    setNotice(null)
    try {
      await api.revokeCohortException(exception.id)
      setNotice({
        tone: 'info',
        text: `Device group exception for ${policyRuleLabel(
          fleet?.policies.find((policy) => policy.id === exception.policyId),
          exception.ruleId,
        )} (${exception.groupName}) revoked.`,
      })
      await load()
    } catch (error) {
      setNotice({
        tone: 'error',
        text: `The device group exception was not revoked: ${failureText(error)}`,
      })
    } finally {
      setBusy(false)
    }
  }
  async function saveDelay(platform: DelayPlatform, days: number) {
    setBusy(true)
    setNotice(null)
    try {
      await (platform === 'macos'
        ? api.setMacOSUpdateDelay(days)
        : api.setIOSUpdateDelay(days))
      setNotice({
        tone: 'info',
        text: `The ${delayCopy[platform].name} update delay is now ${days} day${days === 1 ? '' : 's'}.`,
      })
      await load()
    } catch (error) {
      setNotice({
        tone: 'error',
        text: `The update delay was not set: ${failureText(error)}`,
      })
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    if (!mayRead) return
    // Invalidate the previous view before the next animation frame can load.
    generation.current++
    active.current = true
    const frame = window.requestAnimationFrame(() => void load())
    return () => {
      active.current = false
      window.cancelAnimationFrame(frame)
    }
  }, [load, mayRead])

  useEffect(() => {
    if (fleet === null || !hash.startsWith('#posture-')) return
    document.getElementById(hash.slice(1))?.scrollIntoView()
  }, [fleet, hash])

  return (
    <ListPage
      key={listEpoch}
      eyebrow="Compliance"
      title="Device posture"
      description={
        !whole && (nextCursor !== null || pages.length > 1) ? (
          'Search, filter or sort to read the whole fleet.'
        ) : fleet?.complete === false ? (
          <span role="status">
            This view shows part of the fleet. Search, filters and sort cover
            only the loaded devices.
          </span>
        ) : (
          'Posture for Apple MDM enrolments.'
        )
      }
      filters={mayRead && !showManagement ? <PostureListFilters /> : undefined}
      about={
        <>
          Posture is evaluated from MDM security queries and declarative status
          against rules that mirror the tenant&apos;s Apple compliance policies.
          This is not a cloud access verdict, and nothing on a device changes
          because of it. A change to non-compliant is sent to the subscribed
          notification destinations. The fleet report also includes devices
          managed only by the agent.
        </>
      }
      actions={
        <>
          <Link
            className="ui-inline-link"
            to={location}
            aria-current={!showManagement ? 'page' : undefined}
          >
            Device evidence
          </Link>
          <Link
            className="ui-inline-link"
            to={`${location}#${groupExceptionsAnchor}`}
            aria-current={showManagement ? 'page' : undefined}
          >
            Rules and exceptions
          </Link>
          {consoleLinkVisible('check-policies', session) ? (
            <Link className="ui-inline-link" to="/compliance/check-policies">
              Check policies
            </Link>
          ) : null}
          {mayReadFleetReport ? (
            <Link
              className="ui-inline-link"
              to="/activity/reports?type=compliance-posture"
            >
              Fleet posture report
            </Link>
          ) : null}
          <Link className="ui-inline-link" to="/compliance/benchmarks">
            Benchmarks
          </Link>
          {mayReadSettings ? (
            <Link
              className="ui-inline-link"
              to={settingHref('compliance.evidenceMaximumAgeSeconds')}
            >
              Evidence and offline periods
            </Link>
          ) : null}
        </>
      }
      toolbarActions={
        <Button
          variant="secondary"
          disabled={loading || busy}
          onClick={() => void load()}
        >
          Refresh
        </Button>
      }
      create={
        fleet !== null && mayManage && showManagement
          ? {
              label: 'Grant exception',
              disabled: loading || busy,
              disabledReason: 'Wait until the current request finishes.',
              dialog: ({ open, close }) =>
                open && fleet !== null ? (
                  <GrantExceptionDialog
                    fleet={fleet}
                    busy={busy || loading}
                    onGrant={grantCohort}
                    onClose={close}
                  />
                ) : null,
            }
          : undefined
      }
    >
      {!mayRead ? <p>Reading device posture needs fleet.read.</p> : null}
      {mayRead && loading && fleet === null ? (
        <Skeleton label="Loading device posture" />
      ) : null}
      {failure === 'denied' ? (
        <ErrorState message="This session is not permitted to read device posture." />
      ) : null}
      {failure === 'unavailable' ? (
        <ErrorState
          message={
            fleet === null
              ? 'Device posture could not be loaded.'
              : 'Refresh failed. Showing device posture from the last successful read.'
          }
          action={
            <Button
              variant="secondary"
              disabled={loading || busy}
              onClick={() => void load()}
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {notice !== null ? (
        <p role={notice.tone === 'error' ? 'alert' : 'status'}>{notice.text}</p>
      ) : null}
      {fleet !== null ? (
        <DataRefreshState
          refreshing={loading}
          label="Refreshing device posture"
        >
          {showManagement ? (
            <PostureManagement
              fleet={fleet}
              mayManage={mayManage}
              mayManageUpdateDelay={mayManageUpdateDelay}
              busy={busy || loading}
              onToggle={(policy, rule) => void toggle(policy, rule)}
              onSaveDelay={(platform, days) => void saveDelay(platform, days)}
              onRevokeCohort={(exception) => void revokeCohort(exception)}
            />
          ) : (
            <FleetView
              fleet={fleet}
              onPrevious={
                pageIndex > 0 ? () => setPageIndex(pageIndex - 1) : undefined
              }
              onNext={
                pageIndex + 1 < pages.length
                  ? () => setPageIndex(pageIndex + 1)
                  : nextCursor !== null
                    ? () => void load({ cursor: nextCursor, first: pages[0]! })
                    : undefined
              }
              busy={busy || loading}
            />
          )}
        </DataRefreshState>
      ) : null}
    </ListPage>
  )
}

function postureRecordHref(
  device: api.Device,
  returnTo: string,
  anchor?: string,
  rule?: api.RuleResult,
): string {
  const parameters = new URLSearchParams({ returnTo })
  if (device.enrolmentId === '') parameters.set('source', 'agent')
  if (rule !== undefined) {
    const outcome = postureOutcome(rule.state)
    if (outcome !== null)
      parameters.set(
        'compliance',
        complianceSelectionParameter({
          key: `posture.${rule.ruleId}`,
          outcome,
        }),
      )
  }
  const id = device.enrolmentId || device.deviceId!
  return `/compliance/devices/${encodeURIComponent(id)}?${parameters}${anchor === undefined ? '' : `#${anchor}`}`
}

export function PostureDetail({
  device,
  fleet,
  returnTo = posturePath,
  onFollow,
}: {
  readonly device: api.Device
  readonly fleet: api.Fleet
  readonly returnTo?: string
  readonly onFollow?: () => void
}) {
  return (
    <>
      <FactList
        items={[
          {
            label: 'Enrolment ID',
            value: (
              <IdentifierCopy value={device.enrolmentId} label="enrolment ID" />
            ),
          },
          {
            label: 'Device ID',
            value:
              device.deviceId === null ? (
                'Not linked to a device record'
              ) : (
                <IdentifierCopy value={device.deviceId} label="device ID" />
              ),
          },
          { label: 'Platform', value: platformLabel(device.platform) },
          { label: 'Model', value: device.modelFamily ?? 'Unknown' },
          { label: 'OS version', value: device.osVersion ?? 'Unknown' },
          {
            label: 'Posture',
            value: (
              <Badge tone={verdictTone(device.verdict)}>
                {verdictLabel(device.verdict)}
              </Badge>
            ),
          },
          {
            label: 'Why',
            value: verdictReasonText(device.verdict, fleet),
          },
          ...(device.remediationStatus === undefined
            ? []
            : [
                {
                  label: 'Remediation',
                  value: (
                    <Badge
                      tone={
                        remediationStatusInfo(device.remediationStatus).tone
                      }
                    >
                      {remediationStatusInfo(device.remediationStatus).label}
                    </Badge>
                  ),
                },
              ]),
          {
            label: 'Policy',
            value: `${device.verdict.policyId} version ${device.verdict.policyVersion}`,
          },
          {
            label: 'Evaluated',
            value: (
              <Timestamp
                value={{ kind: 'rfc3339', value: device.verdict.evaluatedAt }}
              />
            ),
          },
          {
            label: 'Last seen',
            value:
              device.verdict.lastSeenAt === null ? (
                'Never'
              ) : (
                <Timestamp
                  value={{ kind: 'rfc3339', value: device.verdict.lastSeenAt }}
                />
              ),
          },
        ]}
      />
      <h3>Rules</h3>
      <ul aria-label="Rule results">
        {device.verdict.rules.map((rule) => (
          <li key={rule.ruleId}>
            {policyRuleLabel(
              fleet.policies.find(
                (policy) => policy.id === device.verdict.policyId,
              ),
              rule.ruleId,
            )}
            : {ruleStateLabels[rule.state]}.{' '}
            <RuleEvidenceDetails
              device={device}
              rule={rule}
              bounds={fleet}
              fleet={fleet}
              deviceExceptionHref={postureRecordHref(
                device,
                returnTo,
                deviceExceptionsAnchor,
              )}
              onFollow={onFollow}
            />
            {rule.evidence.length > 0 ||
            rule.state === 'excepted' ||
            (rule.state !== 'compliant' &&
              postureOutcome(rule.state) !== null) ? (
              <p>
                <Link
                  to={postureRecordHref(
                    device,
                    returnTo,
                    postureResultAnchor(rule.ruleId),
                    rule,
                  )}
                >
                  Open{' '}
                  {policyRuleLabel(
                    fleet.policies.find(
                      (policy) => policy.id === device.verdict.policyId,
                    ),
                    rule.ruleId,
                  )}{' '}
                  {rule.evidence.length > 0 ? 'observation' : 'result'} on the
                  device record
                </Link>
              </p>
            ) : null}
          </li>
        ))}
      </ul>
      <Link to={postureRecordHref(device, returnTo)}>
        Open the device posture record
      </Link>
    </>
  )
}

type PostureSortKey = 'name' | 'posture' | 'lastSeen'
type PostureQueryKey = 'q' | 'state' | 'sort' | 'direction'

function usePostureListView() {
  const { pathname, search, hash } = useLocation()
  const navigate = useNavigate()
  const params = new URLSearchParams(search)
  const query = params.get('q') ?? ''
  const requestedState = params.get('state')
  const state =
    requestedState !== null && Object.hasOwn(stateLabels, requestedState)
      ? (requestedState as api.State)
      : ''
  const sortKey = params.get('sort')
  const sort: TableSort<PostureSortKey> | null =
    sortKey === 'name' || sortKey === 'posture' || sortKey === 'lastSeen'
      ? {
          key: sortKey,
          direction:
            params.get('direction') === 'desc' ? 'descending' : 'ascending',
        }
      : null
  const update = (patch: Partial<Record<PostureQueryKey, string>>) => {
    const next = new URLSearchParams(search)
    for (const [key, value] of Object.entries(patch)) {
      if (value === '') next.delete(key)
      else next.set(key, value)
    }
    void navigate(
      { pathname, search: next.toString(), hash },
      { replace: true, preventScrollReset: true },
    )
  }
  return { query, state, sort, update } as const
}

function PostureListFilters() {
  const { query, state, update } = usePostureListView()
  const search = query.trim()
  return (
    <FilterBar
      label="Device posture filters"
      activeFilters={[
        ...(search
          ? [
              {
                key: 'search',
                label: `Search: ${search}`,
                onRemove: () => update({ q: '' }),
              },
            ]
          : []),
        ...(state
          ? [
              {
                key: 'state',
                label: `Posture: ${stateLabels[state]}`,
                onRemove: () => update({ state: '' }),
              },
            ]
          : []),
      ]}
      onClear={() => update({ q: '', state: '' })}
    >
      <Field id="posture-search" label="Search devices">
        <Input
          type="search"
          value={query}
          onChange={(event) => update({ q: event.target.value })}
        />
      </Field>
      <Field id="posture-state" label="Posture state">
        <NativeSelect
          value={state}
          onChange={(event) => update({ state: event.target.value })}
        >
          <NativeSelectOption value="">All states</NativeSelectOption>
          {Object.entries(stateLabels).map(([value, label]) => (
            <NativeSelectOption key={value} value={value}>
              {label}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </Field>
    </FilterBar>
  )
}

const postureSortValue: Record<
  PostureSortKey,
  (device: api.Device) => string | null
> = {
  name: mdmEnrolmentName,
  posture: (device) => verdictLabel(device.verdict),
  lastSeen: (device) => timestampSortKey(device.verdict.lastSeenAt),
}

function findPostureDevices(
  devices: readonly api.Device[],
  query: string,
  state: api.State | '',
  sort: TableSort<PostureSortKey> | null,
): api.Device[] {
  const needle = query.trim().toLocaleLowerCase()
  const matches = devices.filter(
    (device) =>
      (!state || device.verdict.state === state) &&
      (!needle ||
        [
          mdmEnrolmentName(device),
          device.logicalName,
          device.serialNumber,
          platformLabel(device.platform),
          device.osVersion,
        ].some((value) => value?.toLocaleLowerCase().includes(needle))),
  )
  if (sort === null) return matches
  const sortValue = postureSortValue[sort.key]
  const direction = sort.direction === 'ascending' ? 1 : -1
  return matches.sort((left, right) => {
    const a = sortValue(left)
    const b = sortValue(right)
    if (a === b) return 0
    if (a === null) return 1
    if (b === null) return -1
    return direction * a.localeCompare(b, undefined, { sensitivity: 'base' })
  })
}

export function FleetView({
  fleet,
  onPrevious,
  onNext,
  busy,
}: {
  readonly onPrevious?: (() => void) | undefined
  readonly onNext?: (() => void) | undefined
  readonly fleet: api.Fleet
  readonly busy: boolean
}) {
  const { pathname, search, hash } = useLocation()
  const returnTo = `${pathname}${search}${hash}`
  const [detailId, setDetailId] = useState<string | null>(null)
  const view = usePostureListView()
  const devices = findPostureDevices(
    fleet.devices,
    view.query,
    view.state,
    view.sort,
  )
  const filtered = view.query.trim() !== '' || view.state !== ''
  const deviceKey = (device: api.Device) =>
    device.enrolmentId || device.deviceId!
  const detail = fleet.devices.find((device) => deviceKey(device) === detailId)
  return (
    <>
      {detail !== undefined ? (
        <CreateDrawer
          open
          title={`Posture details for ${detail.modelFamily ?? detail.platform}`}
          onClose={() => setDetailId(null)}
        >
          <PostureDetail
            device={detail}
            fleet={fleet}
            returnTo={returnTo}
            onFollow={() => setDetailId(null)}
          />
        </CreateDrawer>
      ) : null}
      <Table
        caption="Devices"
        rowKey={deviceKey}
        rows={devices.map((device) => ({ ...device, details: '' }))}
        rowHref={(device) => postureRecordHref(device, returnTo)}
        stickyHeader
        density="dense"
        sort={view.sort}
        onSortChange={(sort) =>
          view.update({
            sort: sort.key,
            direction: sort.direction === 'descending' ? 'desc' : '',
          })
        }
        empty={
          filtered && fleet.devices.length > 0
            ? 'No loaded devices match the filters.'
            : 'No MDM device with a posture policy is enrolled.'
        }
        columns={[
          {
            key: 'enrolmentId',
            header: 'Device',
            primary: true,
            sortKey: 'name',
            render: (device) => {
              const name = mdmEnrolmentName(device)
              const logical = secondaryName(name, device)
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
            key: 'platform',
            header: 'Platform',
            render: (device) => platformLabel(device.platform),
          },
          {
            key: 'osVersion',
            header: 'OS version',
            render: (device) => device.osVersion ?? 'Unknown',
          },
          {
            key: 'verdict',
            header: 'Posture',
            sortKey: 'posture',
            render: (device) => (
              <>
                <Badge tone={verdictTone(device.verdict)}>
                  {verdictLabel(device.verdict)}
                </Badge>
                {device.remediationStatus !== undefined ? (
                  <>
                    {' '}
                    <Badge
                      tone={
                        remediationStatusInfo(device.remediationStatus).tone
                      }
                    >
                      {remediationStatusInfo(device.remediationStatus).label}
                    </Badge>
                  </>
                ) : null}
              </>
            ),
          },
          {
            key: 'modelFamily',
            header: 'Why',
            render: (device) => {
              const deciding = decidingRule(device.verdict)
              const platform = updateDelayPlatform(device.platform)
              const unsetDelay =
                deciding?.ruleId === 'os-current' &&
                deciding.reason === 'reference-missing' &&
                platform !== null &&
                platformDelayIsUnset(fleet, platform)
                  ? platform
                  : null
              return (
                <>
                  {deciding === undefined ? null : (
                    <>
                      <Link
                        to={postureRecordHref(
                          device,
                          returnTo,
                          postureResultAnchor(deciding.ruleId),
                          deciding,
                        )}
                      >
                        {policyRuleLabel(
                          fleet.policies.find(
                            (policy) => policy.id === device.verdict.policyId,
                          ),
                          deciding.ruleId,
                        )}
                      </Link>
                      :{' '}
                    </>
                  )}
                  {verdictReasonText(device.verdict, fleet)}
                  {unsetDelay === null ? null : (
                    <p className="m-0">
                      <Link to={updateDelayHref(unsetDelay)}>
                        {platformLabel(unsetDelay)} update delay is not set
                      </Link>
                    </p>
                  )}
                </>
              )
            },
          },
          {
            key: 'deviceId',
            header: 'Last seen',
            sortKey: 'lastSeen',
            render: (device) =>
              device.verdict.lastSeenAt === null ? (
                'Never'
              ) : (
                <Timestamp
                  value={{ kind: 'rfc3339', value: device.verdict.lastSeenAt }}
                />
              ),
          },
          {
            key: 'details',
            header: 'Details',
            render: (device) => (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setDetailId(deviceKey(device))}
              >
                Details
                <span className="sr-only">
                  {' '}
                  for {mdmEnrolmentName(device)} {deviceKey(device)}
                </span>
              </Button>
            ),
          },
        ]}
      />
      {onPrevious && (
        <Button variant="secondary" disabled={busy} onClick={onPrevious}>
          Previous page
        </Button>
      )}
      {onNext && (
        <Button variant="secondary" disabled={busy} onClick={onNext}>
          Next page
        </Button>
      )}
      <Panel>
        <h2>Summary</h2>
        {!fleet.complete || filtered ? (
          <p>Counts reflect the first read, before filtering.</p>
        ) : null}
        <ul aria-label="Posture counts">
          <li>Compliant: {fleet.counts.compliant}</li>
          <li>Non-compliant: {fleet.counts.nonCompliant}</li>
          <li>Stale: {fleet.counts.stale}</li>
          <li>Unknown: {fleet.counts.unknown}</li>
          <li>Not evaluated: {fleet.counts.evaluationError}</li>
        </ul>
        <p>
          Evaluated <Timestamp value={{ kind: 'rfc3339', value: fleet.asOf }} />
          . Facts older than {periodText(fleet.factMaxAgeSeconds)} are stale; a
          device not seen for more than{' '}
          {periodText(fleet.offlineNonCompliantSeconds)} is non-compliant.
          Administrators change both periods in Settings &gt; Features.
        </p>
      </Panel>
    </>
  )
}

export function PostureManagement({
  fleet,
  mayManage,
  mayManageUpdateDelay,
  busy,
  onToggle,
  onSaveDelay,
  onRevokeCohort,
}: {
  readonly fleet: api.Fleet
  readonly mayManage: boolean
  readonly mayManageUpdateDelay: boolean
  readonly busy: boolean
  readonly onToggle: (policy: api.Policy, rule: api.Rule) => void
  readonly onSaveDelay: (platform: DelayPlatform, days: number) => void
  readonly onRevokeCohort: (exception: api.CohortExceptionRecord) => void
}) {
  return (
    <>
      <DeviceGroupExceptionsPanel
        fleet={fleet}
        mayManage={mayManage}
        busy={busy}
        onRevoke={onRevokeCohort}
      />
      <UpdateDelayPanel
        platform="ios"
        setting={fleet.iosUpdateDelay}
        mayManage={mayManageUpdateDelay}
        busy={busy}
        onSave={(days) => onSaveDelay('ios', days)}
      />
      <UpdateDelayPanel
        platform="macos"
        setting={fleet.macosUpdateDelay}
        mayManage={mayManageUpdateDelay}
        busy={busy}
        onSave={(days) => onSaveDelay('macos', days)}
      />
      {fleet.policies.map((policy) => (
        <Panel key={policy.id}>
          <h2>
            Rules ({platformLabel(policy.platform)}, version {policy.version})
          </h2>
          <ul aria-label={`${platformLabel(policy.platform)} rules`}>
            {policy.rules
              .filter((rule) => !rule.authoredOnly)
              .map((rule) => (
                <li key={rule.id}>
                  <span id={postureRuleAnchor(policy.id, rule.id)}>
                    {rule.name ?? ruleLabel(rule.id)}
                    {ruleStatusText(rule)}
                  </span>{' '}
                  {mayManage && !rule.id.startsWith('inventory-') ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      disabled={busy}
                      aria-describedby={postureRuleAnchor(policy.id, rule.id)}
                      onClick={() => onToggle(policy, rule)}
                    >
                      {rule.switchedOff ? 'Switch on' : 'Switch off'}
                    </Button>
                  ) : null}
                </li>
              ))}
          </ul>
          {mayManage ? null : (
            <p>Only an Owner or Admin can switch a rule off or on.</p>
          )}
        </Panel>
      ))}
    </>
  )
}

type CohortGrant = (
  group: DeviceGroup,
  groupRevision: number,
  policy: api.Policy,
  ruleId: string,
  expiresAt: string,
) => Promise<string | null>

// DeviceGroupExceptionsPanel lists every device group exception and, for an
// Owner, revokes a live one. Granting is the toolbar's dialog. An exception
// applies to members of the group revision pinned at grant, only while that
// pinned revision is still current when posture is read.
function DeviceGroupExceptionsPanel({
  fleet,
  mayManage,
  busy,
  onRevoke,
}: {
  readonly fleet: api.Fleet
  readonly mayManage: boolean
  readonly busy: boolean
  readonly onRevoke: (exception: api.CohortExceptionRecord) => void
}) {
  return (
    <Panel>
      <h2 id={groupExceptionsAnchor}>Device group exceptions</h2>
      <p>
        A device group exception sets one rule aside for members of a static
        device group where the selected policy applies, until it expires, for
        example storage encryption on servers. It covers the group&apos;s
        members as they were when it was granted, and stops covering anyone once
        the group changes. The rule still shows what each device reports.
      </p>
      <Table
        caption="Device group exceptions"
        rowKey={(exception) => exception.id}
        rows={fleet.cohortExceptions}
        empty="No device group exception has been granted."
        columns={[
          {
            key: 'ruleId',
            header: 'Rule',
            render: (exception) => (
              <span id={`${groupExceptionsAnchor}-${exception.id}`}>
                {policyRuleLabel(
                  fleet.policies.find(
                    (policy) => policy.id === exception.policyId,
                  ),
                  exception.ruleId,
                )}
              </span>
            ),
          },
          {
            key: 'groupName',
            header: 'Device group',
            render: (exception) => exception.groupName,
          },
          {
            key: 'policyId',
            header: 'Platform',
            render: (exception) =>
              platformLabel(
                fleet.policies.find((p) => p.id === exception.policyId)
                  ?.platform ?? exception.policyId,
              ),
          },
          {
            key: 'state',
            header: 'State',
            render: (exception) => (
              <>
                {exception.state}
                {exception.revokedAt !== null
                  ? `, revoked ${localTimestamp(exception.revokedAt)}`
                  : ''}
                {exception.state === 'active' && exception.groupChanged
                  ? '. Group changed since grant, re-grant to continue: this exception no longer covers any device'
                  : ''}
              </>
            ),
          },
          {
            key: 'groupRevision',
            header: 'Pinned revision',
            render: (exception) => String(exception.groupRevision),
          },
          {
            key: 'expiresAt',
            header: 'Expires',
            render: (exception) => (
              <Timestamp
                value={{ kind: 'rfc3339', value: exception.expiresAt }}
              />
            ),
          },
          ...(mayManage
            ? [
                {
                  key: 'id' as const,
                  header: 'Actions',
                  render: (exception: api.CohortExceptionRecord) =>
                    exception.state === 'active' ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={busy}
                        onClick={() => onRevoke(exception)}
                      >
                        {`Revoke ${policyRuleLabel(
                          fleet.policies.find(
                            (policy) => policy.id === exception.policyId,
                          ),
                          exception.ruleId,
                        )} device group exception for ${exception.groupName}`}
                      </Button>
                    ) : null,
                },
              ]
            : []),
        ]}
      />
      {mayManage ? null : (
        <p>
          Only an Owner or Admin can grant or revoke a device group exception.
        </p>
      )}
    </Panel>
  )
}

// GrantExceptionDialog grants one rule of one policy to a device group's
// members. It is mounted only while open, so every open starts from empty
// fields and a fresh group list, and nothing can be sent without a preview of
// the group revision the grant will pin.
function GrantExceptionDialog({
  fleet,
  busy,
  onGrant,
  onClose,
}: {
  readonly fleet: api.Fleet
  readonly busy: boolean
  readonly onGrant: CohortGrant
  readonly onClose: () => void
}) {
  const groupsAPI = useMemo(() => createDeviceGroupsAPI(), [])
  const [groups, setGroups] = useState<readonly DeviceGroup[] | null>(null)
  const [groupsFailed, setGroupsFailed] = useState(false)
  const [groupId, setGroupId] = useState('')
  const [previewRefresh, setPreviewRefresh] = useState(0)
  const [previewResult, setPreviewResult] = useState<{
    readonly groupId: string
    readonly refresh: number
    readonly value: api.CohortPreview | null
  } | null>(null)
  // A selection (including A → B → A) or refresh starts a new request. Only
  // that request's result may enable a grant; effects need no reset render.
  const currentPreview =
    previewResult?.groupId === groupId &&
    previewResult.refresh === previewRefresh
      ? previewResult
      : null
  const preview = currentPreview?.value ?? null
  const previewFailed = currentPreview !== null && preview === null
  useEffect(() => {
    let live = true
    if (groupId !== '') {
      void api.previewCohortException(groupId).then(
        (loaded) => {
          if (live && loaded.groupId === groupId)
            setPreviewResult({
              groupId,
              refresh: previewRefresh,
              value: loaded,
            })
        },
        () => {
          if (live)
            setPreviewResult({ groupId, refresh: previewRefresh, value: null })
        },
      )
    }
    return () => {
      live = false
    }
  }, [groupId, previewRefresh])
  const [policyId, setPolicyId] = useState('')
  const [ruleId, setRuleId] = useState('')
  const [expiryDate, setExpiryDate] = useState('')
  const [invalid, setInvalid] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  useEffect(() => {
    let live = true
    void (async () => {
      const loaded: DeviceGroup[] = []
      let cursor: string | undefined
      try {
        for (let page = 0; page < 20; page++) {
          const result = await groupsAPI.list(
            cursor === undefined ? {} : { cursor },
          )
          loaded.push(...result.items)
          if (result.nextCursor === null) break
          cursor = result.nextCursor
        }
        if (live) setGroups(loaded)
      } catch {
        if (live) setGroupsFailed(true)
      }
    })()
    return () => {
      live = false
    }
  }, [groupsAPI])
  const policy = fleet.policies.find((candidate) => candidate.id === policyId)
  async function submit() {
    const group = groups?.find((candidate) => candidate.id === groupId)
    const expiresAt = api.expiryFor(expiryDate)
    const valid =
      group !== undefined &&
      preview !== null &&
      preview.groupId === groupId &&
      policy !== undefined &&
      policy.rules.some((rule) => rule.id === ruleId && !rule.authoredOnly) &&
      expiresAt !== null
    setInvalid(!valid)
    if (!valid) return
    setFailure(null)
    const refused = await onGrant(
      group,
      preview.groupRevision,
      policy,
      ruleId,
      expiresAt,
    )
    if (refused === null) onClose()
    else setFailure(refused)
  }
  return (
    <CreateDialog
      open
      title="Grant a device group exception"
      submitLabel="Grant device group exception"
      busy={busy}
      submitDisabled={
        groupsFailed || preview === null || preview.groupId !== groupId
      }
      error={failure ?? undefined}
      onSubmit={() => void submit()}
      onClose={onClose}
    >
      {groupsFailed ? (
        <p role="alert">Device groups could not be loaded.</p>
      ) : (
        <>
          <Field id="posture-cohort-group" label="Device group">
            <NativeSelect
              value={groupId}
              disabled={busy || groups === null}
              onChange={(event) => {
                setGroupId(event.target.value)
                setPreviewRefresh((value) => value + 1)
                setInvalid(false)
              }}
            >
              <option value="">
                {groups === null ? 'Loading device groups' : 'Choose a group'}
              </option>
              {(groups ?? []).map((group) => (
                <option key={group.id} value={group.id}>
                  {group.name}
                </option>
              ))}
            </NativeSelect>
          </Field>
          {preview !== null && preview.groupId === groupId ? (
            <p>
              Grant pins revision {preview.groupRevision}. Group membership:{' '}
              {preview.memberCount} distinct MDM enrolments. This is not a count
              of devices covered by the selected policy; the exception applies
              only where that policy applies.
            </p>
          ) : groupId !== '' ? (
            <p role={previewFailed ? 'alert' : 'status'}>
              {previewFailed
                ? 'Group membership could not be previewed. Choose a static group or refresh membership.'
                : 'Loading group membership…'}
            </p>
          ) : null}
          <Button
            type="button"
            variant="secondary"
            disabled={busy || groupId === ''}
            onClick={() => setPreviewRefresh((value) => value + 1)}
          >
            Refresh membership
          </Button>
          <Field id="posture-cohort-policy" label="Policy">
            <NativeSelect
              value={policyId}
              disabled={busy}
              onChange={(event) => {
                setPolicyId(event.target.value)
                setRuleId('')
                setInvalid(false)
              }}
            >
              <option value="">Choose a policy</option>
              {fleet.policies.map((candidate) => (
                <option key={candidate.id} value={candidate.id}>
                  {platformLabel(candidate.platform)}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field id="posture-cohort-rule" label="Rule to set aside">
            <NativeSelect
              value={ruleId}
              disabled={busy || policy === undefined}
              onChange={(event) => {
                setRuleId(event.target.value)
                setInvalid(false)
              }}
            >
              <option value="">Choose a rule</option>
              {(policy?.rules ?? [])
                .filter((rule) => !rule.authoredOnly)
                .map((rule) => (
                  <option key={rule.id} value={rule.id}>
                    {rule.name ?? ruleLabel(rule.id)}
                  </option>
                ))}
            </NativeSelect>
          </Field>
          <Field
            id="posture-cohort-expiry"
            label="Expires at the end of (UTC)"
            hint={`At most ${Math.round(fleet.exceptionMaximumSeconds / 86400)} days from now.`}
            error={
              invalid
                ? 'Choose a group, a policy, a rule and an expiry date.'
                : undefined
            }
          >
            <input
              type="date"
              value={expiryDate}
              disabled={busy}
              max={latestExpiryDate(
                new Date(fleet.asOf),
                fleet.exceptionMaximumSeconds,
              )}
              onChange={(event) => {
                setExpiryDate(event.target.value)
                setInvalid(false)
              }}
            />
          </Field>
        </>
      )}
    </CreateDialog>
  )
}

type DelayPlatform = UpdateDelayPlatform

// The words each platform's delay panel uses. The macOS delay is the Owner's
// only: deferrals a profile or declaration sets on the Mac are not read.
const delayCopy: Readonly<
  Record<
    DelayPlatform,
    {
      readonly name: string
      readonly devices: string
      readonly unset: string
      readonly hint: string
      readonly note: string
    }
  >
> = {
  ios: {
    name: 'iOS and iPadOS',
    devices: 'iPhone and iPad are',
    unset:
      'No delay is set, so OS up to date cannot be assessed on iPhone and iPad: the rule stays unknown until a fleet-wide operator sets one.',
    hint: "Set it to match the tenant's iOS update delay.",
    note: '',
  },
  macos: {
    name: 'macOS',
    devices: 'Macs are',
    unset:
      'No delay is set, so OS up to date cannot be assessed on Macs: the rule stays unknown until a fleet-wide operator sets one.',
    hint: "Set it to match the tenant's macOS update deferral.",
    note: ' Deferrals a profile or declaration sets on the Mac are not read.',
  },
}

// UpdateDelayPanel shows the delay one platform's OS currency is judged
// against and, for an Owner, sets it. With no delay set, the rule cannot be
// assessed: the panel says so and offers no default.
function UpdateDelayPanel({
  platform,
  setting,
  mayManage,
  busy,
  onSave,
}: {
  readonly platform: DelayPlatform
  readonly setting: api.UpdateDelay
  readonly mayManage: boolean
  readonly busy: boolean
  readonly onSave: (days: number) => void
}) {
  const [draft, setDraft] = useState(
    setting.delayDays === null ? '' : String(setting.delayDays),
  )
  const [invalid, setInvalid] = useState(false)
  const copy = delayCopy[platform]
  function submit(event: FormEvent) {
    event.preventDefault()
    const days = delayFromDraft(draft, setting.maximumDays)
    setInvalid(days === null)
    if (days !== null) onSave(days)
  }
  return (
    <Panel>
      <h2 id={updateDelayAnchor(platform)}>{copy.name} update delay</h2>
      <p>
        {setting.delayDays === null
          ? copy.unset
          : `${copy.devices} expected to run the newest release for their hardware that was posted at least ${setting.delayDays} day${setting.delayDays === 1 ? '' : 's'} ago, from the recorded update catalogue.${copy.note}`}
      </p>
      {setting.changedAt !== null ? (
        <p>
          Last set{' '}
          <Timestamp value={{ kind: 'rfc3339', value: setting.changedAt }} />.
        </p>
      ) : null}
      {mayManage ? (
        <form aria-label={`${copy.name} update delay`} onSubmit={submit}>
          <Field
            id={`posture-${platform}-update-delay`}
            label="Update delay (days)"
            hint={`0 to ${setting.maximumDays}. ${copy.hint}`}
            error={
              invalid
                ? `Enter a whole number of days from 0 to ${setting.maximumDays}.`
                : undefined
            }
          >
            <input
              inputMode="numeric"
              value={draft}
              disabled={busy}
              onChange={(event) => {
                setDraft(event.target.value)
                setInvalid(false)
              }}
              required
            />
          </Field>
          <Button type="submit" disabled={busy}>
            Set update delay
          </Button>
        </form>
      ) : (
        <p>
          Setting the {copy.name} update delay requires fleet-wide operations
          editing rights.
        </p>
      )}
    </Panel>
  )
}
