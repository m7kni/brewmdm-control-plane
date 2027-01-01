import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  CreateDialog,
  DataLoadingState,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  ListPage,
  PermissionState,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { TargetPicker } from '../../components/target-picker'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { createGroupProfileAssignment } from '../mdm-profiles/mdm-profiles-api'
import { loadFleet, type Device } from '../mdm-posture/posture-api'
import {
  importBenchmark,
  loadCatalogue,
  loadConfiguration,
  loadDetail,
  loadDeviceReport,
  loadFleetReport,
  type BenchmarkCatalogue,
  type BenchmarkDetail,
  type BenchmarkDevice,
  type BenchmarkFleet,
  type BenchmarkImport,
  type BenchmarkRule,
  type Disposition,
} from './benchmark-api'
import {
  assignFailureText,
  deviceRuleText,
  dispositionLabels,
  fleetRuleText,
  importedPolicyText,
  importFailureText,
  refusedReleaseText,
  reviewedVersionText,
  ruleMappingText,
  ruleReasonText,
  sourceHref,
  suggestedPolicyName,
} from './benchmark-model'

const tones: Readonly<Record<Disposition, 'success' | 'info' | 'neutral'>> = {
  enforceable: 'success',
  'check-only': 'info',
  unsupported: 'neutral',
}

interface BenchmarkRow extends BenchmarkRule {
  readonly mapping: string
  readonly fleet: string
  readonly device: string
}

type RuleSortKey = 'id' | 'disposition'
const rulesPerPage = 25
const historyAnchor = '#benchmark-import-history'

type DeviceRead =
  BenchmarkDevice | { revision: string; enrolmentId: string; error: string }

function failureMessage(error: unknown): string {
  return error instanceof Error && error.message !== ''
    ? error.message
    : 'The request failed.'
}

// The revision shown first: the newest shipped one or, when none is offered, the
// newest import.
function firstRevision(catalogue: BenchmarkCatalogue): string | null {
  return (
    catalogue.releases[0]?.revision ?? catalogue.imports[0]?.revision ?? null
  )
}

export function BenchmarksPage() {
  const { hasCapability } = useCapabilities()
  const { pathname, search: urlSearch, hash } = useLocation()
  const navigate = useNavigate()
  const onHistory = hash === historyAnchor
  const catalogueHref = `${pathname}${urlSearch}`
  const focusRules = useRef(false)
  const [pageIndex, setPageIndex] = useState(0)
  const [catalogue, setCatalogue] = useState<BenchmarkCatalogue | null>(null)
  const [historyCursor, setHistoryCursor] = useState<string | null>(null)
  const [revision, setRevision] = useState<string | null>(null)
  const [detail, setDetail] = useState<BenchmarkDetail | null>(null)
  const [fleet, setFleet] = useState<BenchmarkFleet | null>(null)
  const [macs, setMacs] = useState<readonly Device[]>([])
  const [enrolmentId, setEnrolmentId] = useState('')
  const [device, setDevice] = useState<DeviceRead | null>(null)
  const [disposition, setDisposition] = useState<Disposition | ''>('')
  const [search, setSearch] = useState('')
  const [ruleSort, setRuleSort] = useState<TableSort<RuleSortKey> | null>(null)
  const rulesSection = useRef<HTMLElement>(null)
  const [catalogueDenied, setCatalogueDenied] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  // Retry reads again everything the page shows, not only the catalogue.
  const [attempt, setAttempt] = useState(0)
  const [notice, setNotice] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [importOpen, setImportOpen] = useState(false)
  const [policyName, setPolicyName] = useState('')
  const [assignOpen, setAssignOpen] = useState(false)
  const [groupIds, setGroupIds] = useState<readonly string[]>([])
  const [formError, setFormError] = useState<string | null>(null)
  // One key per group, kept until the assignment is accepted, so a retry of an
  // unanswered request is a replay and never a second assignment.
  const assignKeys = useRef(new Map<string, string>())

  useEffect(() => {
    if (!onHistory && focusRules.current && rulesSection.current) {
      rulesSection.current.focus()
      focusRules.current = false
    }
    if (hash === '#benchmark-source')
      document.getElementById('benchmark-source')?.scrollIntoView()
  }, [onHistory, hash, detail])

  const retry = useCallback(() => {
    setLoadError(null)
    setAttempt((current) => current + 1)
  }, [])

  useEffect(() => {
    let active = true
    loadCatalogue(historyCursor).then(
      (loaded) => {
        if (!active) return
        setCatalogue(loaded)
        setRevision((current) => current ?? firstRevision(loaded))
      },
      (error: unknown) => {
        if (!active) return
        if (
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 403
        ) {
          setCatalogueDenied(true)
        } else {
          setLoadError(failureMessage(error))
        }
      },
    )
    return () => {
      active = false
    }
  }, [attempt, historyCursor])

  useEffect(() => {
    let active = true
    loadFleet().then(
      (loaded) => {
        if (active)
          setMacs(loaded.devices.filter((item) => item.platform === 'macos'))
      },
      () => undefined,
    )
    return () => {
      active = false
    }
  }, [attempt])

  useEffect(() => {
    if (revision === null) return
    let active = true
    loadDetail(revision).then(
      (loaded) => {
        if (active) setDetail(loaded)
      },
      (error: unknown) => {
        if (active) setLoadError(failureMessage(error))
      },
    )
    // Without the fleet read the mapped rules say so; they never read as met.
    loadFleetReport(revision).then(
      (loaded) => {
        if (active) setFleet(loaded)
      },
      () => {
        if (active) setFleet(null)
      },
    )
    return () => {
      active = false
    }
  }, [revision, attempt])

  useEffect(() => {
    if (revision === null || enrolmentId === '') return
    let active = true
    loadDeviceReport(revision, enrolmentId).then(
      (loaded) => {
        if (active) setDevice(loaded)
      },
      (error: unknown) => {
        if (active)
          setDevice({ revision, enrolmentId, error: failureMessage(error) })
      },
    )
    return () => {
      active = false
    }
  }, [revision, enrolmentId, attempt])

  const summary = catalogue?.releases.find((item) => item.revision === revision)
  const live = summary?.hasLiveImport === true

  const showHistoryPage = (cursor: string | null) => {
    setCatalogue(null)
    setHistoryCursor(cursor)
  }

  const openImport = () => {
    if (summary === undefined) return
    setPolicyName(suggestedPolicyName(summary))
    setFormError(null)
    setImportOpen(true)
  }
  const submitImport = async () => {
    if (revision === null) return
    const name = policyName.trim()
    if (name === '') {
      setFormError('Name the check policy.')
      return
    }
    setBusy(true)
    try {
      const record = await importBenchmark(revision, name)
      setImportOpen(false)
      setNotice(
        `Imported version ${record.version}. The check policy ${record.checkPolicyName} is assigned to no group yet.`,
      )
      showHistoryPage(null)
      retry()
    } catch (error) {
      setFormError(importFailureText(error))
    } finally {
      setBusy(false)
    }
  }
  const submitAssign = async () => {
    const groupId = groupIds[0]
    if (revision === null || groupId === undefined || summary === undefined) {
      setFormError('Choose a group.')
      return
    }
    setBusy(true)
    try {
      const profile = await loadConfiguration(revision)
      const scope = `${revision}:${groupId}`
      const key = assignKeys.current.get(scope) ?? crypto.randomUUID()
      assignKeys.current.set(scope, key)
      await createGroupProfileAssignment(groupId, summary.title, profile, key)
      assignKeys.current.delete(scope)
      setAssignOpen(false)
      setNotice(
        'Standing profile assignment created. Posture reports the observed setting on each Mac, not whether this profile was installed.',
      )
    } catch (error) {
      setFormError(assignFailureText(error))
    } finally {
      setBusy(false)
    }
  }

  if (catalogueDenied) {
    return (
      <ListPage eyebrow="Compliance" title="Benchmarks">
        <PermissionState capability="fleet.read" />
      </ListPage>
    )
  }

  const selectedDevice =
    device !== null &&
    device.revision === revision &&
    device.enrolmentId === enrolmentId
      ? device
      : null
  const deviceReadAlert =
    selectedDevice !== null && 'error' in selectedDevice ? (
      <p role="alert">This Mac could not be loaded: {selectedDevice.error}</p>
    ) : null

  const currentDetail =
    detail !== null && detail.revision === revision ? detail : null
  const fleetReport =
    fleet !== null && fleet.revision === revision ? fleet : null
  const fleetRules = new Map(fleetReport?.rules.map((rule) => [rule.id, rule]))
  const deviceReport =
    selectedDevice !== null && !('error' in selectedDevice)
      ? selectedDevice
      : null
  const deviceRules = new Map(
    deviceReport?.rules.map((rule) => [rule.id, rule]) ?? [],
  )
  const query = search.trim().toLowerCase()
  const shown = currentDetail?.rules
    .filter((rule) => disposition === '' || rule.disposition === disposition)
    .map((rule) => {
      const line = deviceRules.get(rule.id)
      return {
        ...rule,
        mapping: ruleMappingText(rule),
        fleet:
          rule.posture === null
            ? 'Not checked'
            : fleetRules.has(rule.id)
              ? fleetRuleText(fleetRules.get(rule.id))
              : 'Not loaded',
        device: line === undefined ? 'Not loaded' : deviceRuleText(line),
      }
    })
    .filter(
      (rule) =>
        query === '' ||
        [
          rule.id,
          dispositionLabels[rule.disposition],
          ruleReasonText(rule),
          rule.mapping,
        ].some((value) => value.toLowerCase().includes(query)),
    )
  if (ruleSort !== null) {
    const { key, direction } = ruleSort
    const value = (rule: BenchmarkRow) =>
      key === 'id' ? rule.id : dispositionLabels[rule.disposition]
    shown?.sort((left, right) => {
      const order = value(left).localeCompare(value(right))
      return (
        (direction === 'ascending' ? order : -order) ||
        left.id.localeCompare(right.id)
      )
    })
  }
  const ruleCount = shown?.length ?? 0
  const start =
    Math.min(pageIndex, Math.max(0, Math.ceil(ruleCount / rulesPerPage) - 1)) *
    rulesPerPage
  const end = Math.min(start + rulesPerPage, ruleCount)
  const columns: TableColumn<BenchmarkRow, RuleSortKey>[] = [
    {
      key: 'id',
      header: 'Rule',
      sortKey: 'id',
      primary: true,
      render: (rule) =>
        currentDetail === null ? (
          rule.id
        ) : (
          <a
            className="ui-inline-link"
            href={sourceHref(currentDetail.source, rule.path)}
            target="_blank"
            rel="noreferrer"
          >
            {rule.id}
          </a>
        ),
    },
    {
      key: 'disposition',
      header: 'Coverage',
      sortKey: 'disposition',
      render: (rule) => (
        <Badge tone={tones[rule.disposition]}>
          {dispositionLabels[rule.disposition]}
        </Badge>
      ),
    },
    { key: 'reason', header: 'Reason', render: ruleReasonText },
    { key: 'mapping', header: 'Maps to', render: (row) => row.mapping },
    { key: 'fleet', header: 'Macs', render: (row) => row.fleet },
  ]
  if (enrolmentId !== '') {
    columns.push({
      key: 'device',
      header: 'This Mac',
      render: (row) => row.device,
    })
  }
  const importColumns: TableColumn<BenchmarkImport>[] = [
    {
      key: 'version',
      header: 'Version',
      primary: true,
      render: (item) => `${item.baselineId} v${item.version}`,
    },
    {
      key: 'checkPolicyName',
      header: 'Check policy',
      render: importedPolicyText,
    },
    {
      key: 'revision',
      header: 'Revision',
      render: (item) => item.revision.slice('sha256:'.length).slice(0, 12),
    },
    {
      key: 'importedAt',
      header: 'Imported',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.importedAt }} />
      ),
    },
    {
      key: 'id',
      header: 'Actions',
      hideable: false,
      render: (item) => (
        <Button
          variant="secondary"
          size="sm"
          onClick={() => {
            if (item.revision !== revision) setPageIndex(0)
            setRevision(item.revision)
            focusRules.current = true
            void navigate(catalogueHref)
          }}
        >
          Show rules
        </Button>
      ),
    },
  ]

  return (
    <ListPage
      eyebrow="Compliance"
      title="Benchmarks"
      description="Compare benchmark rules with configuration and Mac posture evidence."
      about={
        <>
          Importing a benchmark records its version and creates its posture
          checks as a check policy assigned to no group. Nothing on a Mac
          changes until you assign the policy or the configuration. Deviations
          are the posture results themselves; grant an exception from the
          Mac&apos;s posture page. A count of rules is not a verdict on a Mac.
        </>
      }
      actions={
        <>
          <Link className="ui-inline-link" to="/compliance/device-posture">
            Device posture
          </Link>
          <Link className="ui-inline-link" to="/compliance/check-policies">
            Check policies
          </Link>
          <Link
            className="ui-inline-link"
            to={catalogueHref}
            aria-current={!onHistory ? 'page' : undefined}
          >
            Rule catalogue
          </Link>
          <Link
            className="ui-inline-link"
            to={`${catalogueHref}${historyAnchor}`}
            aria-current={onHistory ? 'page' : undefined}
          >
            Import history
          </Link>
          {!onHistory && currentDetail !== null ? (
            <Link
              className="ui-inline-link"
              to={`${catalogueHref}#benchmark-source`}
            >
              Benchmark source
            </Link>
          ) : null}
        </>
      }
      filters={
        !onHistory ? (
          <FilterBar label="Benchmark rule filters">
            <Field id="benchmark-search" label="Search rules">
              <input
                type="search"
                value={search}
                onChange={(event) => {
                  setSearch(event.currentTarget.value)
                  setPageIndex(0)
                }}
              />
            </Field>
            <Field id="benchmark-revision" label="Benchmark">
              <NativeSelect
                value={revision ?? ''}
                onChange={(event) => {
                  setRevision(event.currentTarget.value)
                  setPageIndex(0)
                }}
              >
                {revision === null ? <option value="">None</option> : null}
                {(catalogue?.releases ?? []).map((item) => (
                  <option key={item.revision} value={item.revision}>
                    {item.title}
                  </option>
                ))}
                {revision !== null &&
                catalogue !== null &&
                summary === undefined ? (
                  <option value={revision}>Imported revision</option>
                ) : null}
              </NativeSelect>
            </Field>
            <Field id="benchmark-disposition" label="Coverage">
              <NativeSelect
                value={disposition}
                onChange={(event) => {
                  setDisposition(event.currentTarget.value as Disposition | '')
                  setPageIndex(0)
                }}
              >
                <option value="">All rules</option>
                <option value="enforceable">Enforceable</option>
                <option value="check-only">Check only</option>
                <option value="unsupported">Unsupported</option>
              </NativeSelect>
            </Field>
            <Field id="benchmark-mac" label="Mac">
              <NativeSelect
                value={enrolmentId}
                onChange={(event) => setEnrolmentId(event.currentTarget.value)}
              >
                <option value="">None</option>
                {macs.map((item) => (
                  <option key={item.enrolmentId} value={item.enrolmentId}>
                    {`${item.modelFamily ?? 'Mac'} ${item.enrolmentId}`}
                  </option>
                ))}
              </NativeSelect>
            </Field>
          </FilterBar>
        ) : undefined
      }
      toolbarActions={
        !onHistory ? (
          <>
            <Button
              disabled={
                busy || loadError !== null || summary === undefined || live
              }
              disabledReason={
                live
                  ? 'This revision is imported. Retire its check policy to import it again.'
                  : catalogue !== null &&
                      revision !== null &&
                      summary === undefined
                    ? 'BrewMDM does not offer this revision.'
                    : undefined
              }
              onClick={openImport}
            >
              Import benchmark
            </Button>
            <Button
              variant="secondary"
              disabled={
                busy ||
                loadError !== null ||
                summary === undefined ||
                summary.counts.enforceable === 0 ||
                !hasCapability('operations.create')
              }
              onClick={() => {
                setGroupIds([])
                setFormError(null)
                setAssignOpen(true)
              }}
            >
              Assign configuration
            </Button>
          </>
        ) : undefined
      }
    >
      {notice !== null ? <p role="status">{notice}</p> : null}
      {!onHistory ? (
        <section
          aria-label="Benchmark rules list"
          ref={rulesSection}
          tabIndex={-1}
        >
          {summary !== undefined ||
          fleetReport !== null ||
          enrolmentId !== '' ? (
            <p>
              {summary !== undefined ? (
                <span>{`Reviewed for ${reviewedVersionText(summary)}. ${summary.counts.enforceable} enforceable, ${summary.counts.checkOnly} check only, ${summary.counts.unsupported} unsupported. `}</span>
              ) : null}
              {fleetReport !== null ? (
                <span>
                  Macs evaluated{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: fleetReport.asOf }}
                  />
                  .{' '}
                </span>
              ) : null}
              {deviceReport !== null ? (
                <span>
                  This Mac evaluated{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: deviceReport.asOf }}
                  />
                  .{' '}
                </span>
              ) : null}
              {enrolmentId !== '' ? (
                <Link
                  className="ui-inline-link"
                  to={`/devices/enrolments/${enrolmentId}?tab=compliance`}
                >
                  Posture and exceptions for this Mac
                </Link>
              ) : null}
            </p>
          ) : null}
          {deviceReadAlert}
          {loadError !== null ? (
            <ErrorState
              title="Benchmarks could not be loaded"
              message={loadError}
              action={
                <Button variant="secondary" onClick={retry}>
                  Retry
                </Button>
              }
            />
          ) : catalogue !== null && revision === null ? (
            <EmptyState
              title="No benchmark is offered."
              description="BrewMDM offers no benchmark release, and none has been imported."
            />
          ) : shown === undefined ? (
            <DataLoadingState label="Loading benchmark rules" rows={2} />
          ) : shown.length === 0 ? (
            <EmptyState
              title="No rules."
              description={
                query !== ''
                  ? 'No rules match your search and coverage.'
                  : disposition !== ''
                    ? 'No rule of this benchmark has this coverage.'
                    : 'This benchmark has no rules.'
              }
            />
          ) : (
            <>
              <Table
                caption="Benchmark rules"
                columns={columns}
                rows={shown.slice(start, end)}
                rowKey={(rule) => rule.id}
                sort={ruleSort}
                onSortChange={(value) => {
                  setRuleSort(value)
                  setPageIndex(0)
                }}
                density="dense"
              />
              {ruleCount > rulesPerPage ? (
                <div
                  role="group"
                  aria-label="Benchmark rule pages"
                  className="flex flex-wrap items-center gap-2"
                >
                  <span role="status">
                    Rules {start + 1} to {end} of {ruleCount} matching
                  </span>
                  <Button
                    variant="secondary"
                    disabled={start === 0}
                    onClick={() => setPageIndex(start / rulesPerPage - 1)}
                  >
                    Previous page
                  </Button>
                  <Button
                    variant="secondary"
                    disabled={end === ruleCount}
                    onClick={() => setPageIndex(start / rulesPerPage + 1)}
                  >
                    Next page
                  </Button>
                </div>
              ) : null}
            </>
          )}
        </section>
      ) : null}
      {onHistory ? (
        <section
          id="benchmark-import-history"
          aria-labelledby="benchmark-import-heading"
        >
          <h2 id="benchmark-import-heading">Import history</h2>
          {catalogue?.refusedReleases.map((refused) => (
            <p key={refused.name} role="status">
              {refusedReleaseText(refused)}
            </p>
          ))}
          {catalogue === null ? (
            loadError === null ? (
              <DataLoadingState label="Loading import history" rows={1} />
            ) : (
              <ErrorState
                title="Import history could not be loaded"
                message={loadError}
                action={
                  <Button variant="secondary" onClick={retry}>
                    Retry
                  </Button>
                }
              />
            )
          ) : catalogue.imports.length === 0 ? (
            <p>No benchmark imports on this page.</p>
          ) : (
            <Table
              caption="Imports"
              columns={importColumns}
              rows={catalogue.imports}
              rowKey={(item) => item.id}
              density="dense"
            />
          )}
          {catalogue !== null &&
          (historyCursor !== null || catalogue.nextCursor !== null) ? (
            <div role="group" aria-label="Import history pages">
              <Button
                variant="secondary"
                disabled={historyCursor === null}
                onClick={() => showHistoryPage(null)}
              >
                Newest imports
              </Button>
              <Button
                variant="secondary"
                disabled={catalogue.nextCursor === null}
                onClick={() => {
                  if (catalogue.nextCursor !== null)
                    showHistoryPage(catalogue.nextCursor)
                }}
              >
                Older imports
              </Button>
            </div>
          ) : null}
        </section>
      ) : null}
      {!onHistory && currentDetail !== null ? (
        <footer id="benchmark-source">
          <p>{currentDetail.attribution}</p>
          <p>
            <a
              className="ui-inline-link"
              href={sourceHref(
                currentDetail.source,
                currentDetail.source.licence.file.path,
              )}
              target="_blank"
              rel="noreferrer"
            >
              {`Licence: ${currentDetail.source.licence.id}`}
            </a>{' '}
            <a
              className="ui-inline-link"
              href={sourceHref(
                currentDetail.source,
                currentDetail.source.credits.path,
              )}
              target="_blank"
              rel="noreferrer"
            >
              {`${currentDetail.source.project} ${currentDetail.source.release}`}
            </a>
          </p>
        </footer>
      ) : null}
      <CreateDialog
        open={importOpen}
        title="Import benchmark"
        description="Records this revision as the next version and creates its posture checks as a new check policy, assigned to no group."
        submitLabel="Import"
        busy={busy}
        error={formError ?? undefined}
        onClose={() => {
          setImportOpen(false)
          setFormError(null)
        }}
        onSubmit={() => void submitImport()}
      >
        <Field id="benchmark-policy-name" label="Check policy name">
          <input
            required
            value={policyName}
            onChange={(event) => setPolicyName(event.currentTarget.value)}
          />
        </Field>
      </CreateDialog>
      <CreateDialog
        open={assignOpen}
        targetsChanged={groupIds.length > 0}
        title="Assign configuration"
        description={
          summary === undefined
            ? 'Assigns the enforceable rules to a group as one configuration profile, as a standing profile assignment.'
            : `Assigns the enforceable rules to a group as one configuration profile, as a standing profile assignment. Reviewed for ${reviewedVersionText(summary)}: choose a group of Macs on that version.`
        }
        submitLabel="Assign"
        busy={busy}
        error={formError ?? undefined}
        onClose={() => {
          setAssignOpen(false)
          setFormError(null)
        }}
        onSubmit={() => void submitAssign()}
      >
        <TargetPicker
          label="Configuration group"
          kind="group"
          single
          selected={groupIds}
          onChange={setGroupIds}
          disabled={busy}
          active={assignOpen}
        />
      </CreateDialog>
    </ListPage>
  )
}
