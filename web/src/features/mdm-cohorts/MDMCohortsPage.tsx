import { Timestamp } from '../../components/timestamp'
import { NativeSelect } from '@m7kni/ui'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  CreateDialog,
  Dialog,
  EntityPicker,
  Field,
  IdentifierCopy,
  ListPage,
  Panel,
  Table,
  validateUUIDIdentifier,
  type TableColumn,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { distinctTargetLabels } from './cohort-view'
import { consoleHref } from '../../lib/console-links'
import * as api from './cohort-api'
import { ExceptionList } from './ExceptionList'
import {
  countLabel,
  groupNamesLabel,
  kindLabel,
  overlapPayloadKind,
  rolesLabel,
  sourceName,
} from './cohort-view'
import limits from '../../../../api/cohort-limits.v1.json'
import {
  PublishedOverlapNotices,
  type PublishedOverlapWorkload,
} from '../mdm-configuration/SettingOverlapNotice'
import {
  deviceReference,
  devicePickerOptions,
  groupPickerOptions,
  joinExceptions,
  splitExceptions,
  withUnlistedSelections,
} from '../fleet-groups/group-model'

type TargetPage = {
  resource: 'preview' | 'publication'
  id: string
  data: api.Page
}

/**
 * Link targets to their enrolment when the role has device access. Targets
 * without a permitted name are identified as unknown with a short reference.
 */
function DeviceName({
  names,
  id,
  canOpen,
}: {
  readonly names: ReadonlyMap<string, string>
  readonly id: string
  readonly canOpen: boolean
}) {
  const reference = deviceReference(names, id)
  return canOpen ? (
    <Link to={reference.path}>{reference.label}</Link>
  ) : (
    <>{reference.label}</>
  )
}

/** The whole identifier of an unnamed device, behind a copy button. */
function UnnamedDeviceIdentifier({
  names,
  id,
}: {
  readonly names: ReadonlyMap<string, string>
  readonly id: string
}) {
  if (deviceReference(names, id).named) return null
  return (
    <details>
      <summary>Identifier</summary>
      <IdentifierCopy value={id} label="enrolment identifier" />
    </details>
  )
}

/** A name for a screen reader after the visible verb of a row button. */
function Hidden({ children }: { readonly children: string }) {
  return <span className="sr-only"> {children}</span>
}

function sameTargets(saved: api.Workload, draft: api.Workload) {
  const sameIds = (before: readonly string[], after: readonly string[]) => {
    const ids = new Set(before)
    return before.length === after.length && after.every((id) => ids.has(id))
  }
  return (
    sameIds(saved.roles, draft.roles) &&
    sameIds(saved.includeGroups, draft.includeGroups) &&
    sameIds(saved.excludeGroups, draft.excludeGroups) &&
    Object.keys(saved.exceptions).length ===
      Object.keys(draft.exceptions).length &&
    Object.entries(saved.exceptions).every(
      ([id, value]) => draft.exceptions[id] === value,
    )
  )
}

type WorkloadRow = {
  readonly id: string
  readonly workload: api.Workload
  readonly name: string
}
type RoleRow = {
  readonly id: string
  readonly device: api.Choices['devices'][number]
}
type CountRow = { readonly key: string; readonly count: number }
type SourceRow = api.Decision['sources'][number]

const countColumns: readonly TableColumn<CountRow>[] = [
  {
    key: 'key',
    header: 'Measure',
    primary: true,
    render: (row) => countLabel(row.key),
  },
  { key: 'count', header: 'Targets', render: (row) => row.count },
]

/** The add-a-workload dialog: revise a published assignment or add a source. */
function AddWorkloadDialog({
  open,
  close,
  choices,
  canReadGroups,
  full,
  onExisting,
  onSource,
}: {
  readonly open: boolean
  readonly close: () => void
  readonly choices: api.Choices
  readonly canReadGroups: boolean
  readonly full: boolean
  readonly onExisting: (id: string) => void
  readonly onSource: (id: string) => void
}) {
  const [existing, setExisting] = useState('')
  const [source, setSource] = useState('')
  const sourceLabels = distinctTargetLabels(
    choices.sources.map((item) => ({
      id: item.id,
      label: `${kindLabel(item.kind)}: ${item.name}`,
    })),
  )
  const assignmentLabels = distinctTargetLabels(
    choices.workloads.map((item) => {
      const selected = sourceName(choices.sources, item.sourceId)
      const label = `${kindLabel(item.kind)}: ${selected.name}`
      const scope =
        canReadGroups && item.includeGroups.length > 0
          ? ` · Includes ${groupNamesLabel(choices.groups, item.includeGroups)}`
          : ''
      return { id: item.id, label: label + scope }
    }),
  )
  const finish = () => {
    setExisting('')
    setSource('')
    close()
  }
  return (
    <CreateDialog
      open={open}
      title="Add workload"
      description="Revise a published assignment or add a configured workload to this proposal."
      submitLabel="Add to proposal"
      submitDisabled={existing === '' && source === ''}
      onSubmit={() => {
        if (existing !== '') onExisting(existing)
        if (source !== '') onSource(source)
        finish()
      }}
      onClose={finish}
    >
      <Field id="cohort-existing-assignment" label="Existing assignment">
        <NativeSelect
          value={existing}
          onChange={(event) => setExisting(event.target.value)}
        >
          <option value="">Choose an assignment to revise</option>
          {choices.workloads.map((w) => (
            <option key={w.id} value={w.id}>
              {assignmentLabels.get(w.id)}
            </option>
          ))}
        </NativeSelect>
      </Field>
      <Field id="cohort-add-workload" label="Add workload">
        <NativeSelect
          value={source}
          disabled={full}
          onChange={(event) => setSource(event.target.value)}
        >
          <option value="">Choose a configured workload</option>
          {choices.sources.map((s) => (
            <option key={`${s.kind}-${s.id}`} value={s.id}>
              {sourceLabels.get(s.id)}
            </option>
          ))}
        </NativeSelect>
      </Field>
    </CreateDialog>
  )
}

export function MDMCohortsPage() {
  const { administrativeAuthority, hasCapability } = useCapabilities()
  const [choices, setChoices] = useState<api.Choices | null>(null)
  const [workloads, setWorkloads] = useState<api.Workload[]>([])
  const [preview, setPreview] = useState<api.Preview | null>(null)
  const [targetPage, setTargetPage] = useState<TargetPage | null>(null)
  const page = targetPage?.data
  const generation = useRef(0)
  const [publication, setPublication] = useState<api.Publication | null>(null)
  // What the last publish assigned, to warn about the groups' members that
  // already set the same settings.
  const [published, setPublished] = useState<
    readonly PublishedOverlapWorkload[]
  >([])
  const [override, setOverride] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [editing, setEditing] = useState<api.Workload>()
  const [detail, setDetail] = useState<api.Decision | null>(null)
  const owner = administrativeAuthority
  const canPublish = hasCapability('operations.create')
  const canReadGroups = hasCapability('device-groups.read')
  const canOpenEnrolments = hasCapability('fleet.read')
  // Names for every picker and explanation come from the one assignment-sources
  // read; an identifier is never offered as a name.
  const groupOptions = useMemo(
    () =>
      groupPickerOptions(
        (choices?.groups ?? []).filter(
          (group) => group.id !== api.allMacOSDevices,
        ),
        canReadGroups,
      ),
    [choices, canReadGroups],
  )
  const deviceOptions = useMemo(
    () => devicePickerOptions(choices?.devices ?? []),
    [choices],
  )
  const deviceNames = useMemo(
    () =>
      distinctTargetLabels(
        (choices?.devices ?? []).map((d) => ({ id: d.id, label: d.name })),
      ),
    [choices],
  )
  useEffect(() => {
    // Cleanup owns this stable request-generation holder, not a captured value.
    const requests = generation
    let current = true
    void api
      .loadChoices()
      .then((value) => {
        if (current) setChoices(value)
      })
      .catch(() => {
        if (current)
          setError(
            'Assignment sources could not be loaded. Reload the page to try again.',
          )
      })
    return () => {
      current = false
      requests.current++
    }
  }, [])
  if (!hasCapability('operations.read')) return <p>Access denied.</p>
  const invalidate = () => {
    generation.current++
    setPreview(null)
    setOverride('')
    setTargetPage(null)
    setPublication(null)
    setPublished([])
    setDetail(null)
    setError('')
    setBusy(false)
  }
  const run = async (action: (current: () => boolean) => Promise<void>) => {
    const revision = ++generation.current
    const current = () => generation.current === revision
    setBusy(true)
    setError('')
    try {
      await action(current)
    } catch (cause) {
      if (!current()) return
      setError(
        cause instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(cause)
          : 'The assignment request was refused. Refresh the preview before publishing again.',
      )
    } finally {
      if (current()) setBusy(false)
    }
  }
  // Only Done commits the dialog draft to the proposal. Cancelling an edit
  // must leave both the proposal and its preview intact.
  const update = (change: Partial<api.Workload>) => {
    setEditing((current) => current && { ...current, ...change })
  }
  const addSource = (id: string) => {
    const source = choices?.sources.find((s) => s.id === id)
    if (!source) return
    invalidate()
    setWorkloads((old) => [
      ...old,
      {
        id: crypto.randomUUID(),
        kind: source.kind,
        revision: '',
        sourceId: source.id,
        roles: [],
        includeGroups: [],
        excludeGroups: [],
        exceptions: {},
      },
    ])
  }
  const addExisting = (id: string) => {
    const chosen = choices?.workloads.find((w) => w.id === id)
    if (!chosen) return
    invalidate()
    setWorkloads((old) => [
      ...old.filter((w) => w.id !== chosen.id),
      { ...chosen, revision: '' },
    ])
  }
  const builtIn = choices?.groups.find(
    (group) => group.id === api.allMacOSDevices,
  )
  const missingTarget = workloads.some(
    (workload) =>
      workload.includeGroups.length === 0 && workload.roles.length === 0,
  )
  const includesAll = workloads.some((workload) =>
    workload.includeGroups.includes(api.allMacOSDevices),
  )
  const sources = choices?.sources ?? []
  const workloadName = (w: api.Workload) => {
    const named = sourceName(sources, w.sourceId)
    return named.listed ? named.name : kindLabel(w.kind)
  }
  const visibleWorkloads = canPublish ? workloads : (choices?.workloads ?? [])
  const workloadRows: readonly WorkloadRow[] = visibleWorkloads.map((w) => ({
    id: w.id,
    workload: w,
    name: workloadName(w),
  }))
  const overlapTargets = (): readonly PublishedOverlapWorkload[] =>
    workloads.flatMap((workload) => {
      const payloadKind = overlapPayloadKind(workload.kind)
      return payloadKind === null
        ? []
        : [
            {
              id: workload.id,
              name: workloadName(workload),
              payloadKind,
              sourceId: workload.sourceId,
              include: workload.includeGroups,
              exclude: workload.excludeGroups,
              exceptions: Object.keys(workload.exceptions).length > 0,
            },
          ]
    })
  const workloadColumns: readonly TableColumn<WorkloadRow>[] = [
    {
      key: 'name',
      header: 'Workload',
      primary: true,
      render: (row) => (
        <>
          {row.name}{' '}
          <span className="ui-machine-value">
            {kindLabel(row.workload.kind)}
          </span>
        </>
      ),
    },
    {
      key: 'workload',
      header: 'Enrolment profile role',
      label: 'Enrolment profile role',
      render: (row) => rolesLabel(row.workload.roles),
    },
    {
      key: 'id',
      header: 'Included groups',
      render: (row) =>
        groupNamesLabel(choices?.groups ?? [], row.workload.includeGroups),
    },
    {
      key: 'name',
      header: 'Excluded groups',
      render: (row) =>
        groupNamesLabel(choices?.groups ?? [], row.workload.excludeGroups),
    },
    {
      key: 'id',
      header: 'Per-device exceptions',
      render: (row) => (
        <ExceptionList
          devices={choices?.devices ?? []}
          exceptions={row.workload.exceptions}
        />
      ),
    },
  ]
  const noSources =
    choices?.sources.length === 0 && choices.workloads.length === 0
  const backToGroups = canReadGroups ? (
    <Link to="/devices/groups">Back to groups</Link>
  ) : undefined
  if (!canPublish) {
    return (
      <ListPage
        title="Group assignments"
        description="Your access lets you view published assignments. Ask an administrator to change them."
        actions={backToGroups}
      >
        {error && <p role="alert">{error}</p>}
        {choices === null ? (
          error ? null : (
            <p role="status">Loading assignments…</p>
          )
        ) : (
          <>
            {!choices.complete && (
              <p role="status">
                The server returned a partial list. Some assignments or group
                names may be missing.
              </p>
            )}
            <Table
              caption="Published assignments"
              columns={workloadColumns}
              rows={workloadRows}
              rowKey={(row) => row.id}
              empty={
                choices.complete
                  ? 'No published assignments.'
                  : 'No assignments in the partial list.'
              }
            />
          </>
        )}
      </ListPage>
    )
  }
  const proposalColumns: readonly TableColumn<WorkloadRow>[] = [
    ...workloadColumns,
    {
      key: 'id',
      header: 'Actions',
      render: (row) => (
        <>
          <Button
            variant="secondary"
            size="sm"
            disabled={busy}
            onClick={() => setEditing(row.workload)}
          >
            Edit<Hidden>{row.name}</Hidden>
          </Button>{' '}
          <Button
            variant="secondary"
            size="sm"
            disabled={busy}
            onClick={() => {
              setWorkloads((old) => old.filter((w) => w.id !== row.id))
              invalidate()
            }}
          >
            Remove<Hidden>{`${row.name} from proposal`}</Hidden>
          </Button>
        </>
      ),
    },
  ]
  const detailLabel =
    detail === null ? '' : deviceReference(deviceNames, detail.deviceId).label
  const targetRows = (page?.items ?? []).map((d) => ({
    id: `${d.workloadId}-${d.deviceId}`,
    decision: d,
  }))
  const targetColumns: readonly TableColumn<(typeof targetRows)[number]>[] = [
    {
      key: 'id',
      header: 'Device',
      primary: true,
      render: (row) => (
        <>
          <DeviceName
            names={deviceNames}
            id={row.decision.deviceId}
            canOpen={canOpenEnrolments}
          />
          <UnnamedDeviceIdentifier
            names={deviceNames}
            id={row.decision.deviceId}
          />
        </>
      ),
    },
    { key: 'decision', header: 'Result', render: (r) => r.decision.class },
    {
      key: 'decision',
      header: 'Change',
      render: (r) => `${kindLabel(r.decision.kind)}: ${r.decision.delta}`,
    },
    {
      key: 'decision',
      header: 'Delivery',
      render: (r) => r.decision.delivery ?? 'unknown',
    },
    {
      key: 'decision',
      header: 'Observed',
      render: (r) => r.decision.observation,
    },
    {
      key: 'decision',
      header: 'Details',
      render: (r) => (
        <Button
          variant="secondary"
          size="sm"
          onClick={() => setDetail(r.decision)}
        >
          Details
          <Hidden>
            {` for ${deviceReference(deviceNames, r.decision.deviceId).label}`}
          </Hidden>
        </Button>
      ),
    },
  ]
  const roleRows: readonly RoleRow[] = (choices?.devices ?? []).map(
    (device) => ({ id: device.id, device }),
  )
  const roleColumns: readonly TableColumn<RoleRow>[] = [
    {
      key: 'id',
      header: 'Device',
      primary: true,
      render: (row) => (
        <>
          <DeviceName
            names={deviceNames}
            id={row.device.id}
            canOpen={canOpenEnrolments}
          />
          <UnnamedDeviceIdentifier names={deviceNames} id={row.device.id} />
        </>
      ),
    },
    {
      key: 'device',
      header: 'Enrolment profile role',
      render: (row) =>
        row.device.profile.current
          ? rolesLabel([row.device.profile.role])
          : 'Unknown',
    },
    {
      key: 'id',
      header: 'Classify issued profile',
      render: (row) =>
        !row.device.profile.current && row.device.profile.issuanceId ? (
          <NativeSelect
            aria-label={`Role for ${deviceReference(deviceNames, row.device.id).label}`}
            value=""
            disabled={busy}
            onChange={(event) => {
              const value = event.target.value
              if (value) {
                invalidate()
                void run(async (current) => {
                  await api.annotate(row.device.profile.issuanceId, value)
                  if (!current()) return
                  const next = await api.loadChoices()
                  if (current()) setChoices(next)
                })
              }
            }}
          >
            <option value="">Choose role</option>
            <option value="laptop">Laptop</option>
            <option value="server">Unattended server</option>
          </NativeSelect>
        ) : (
          'Not applicable'
        ),
    },
  ]
  const publicationCounts: readonly CountRow[] = publication
    ? (
        [
          'total',
          'pending',
          'unchanged',
          'materialised',
          'blocked',
          'superseded',
          'queued',
          'delivered',
          'deliveryFailed',
          'deliveryUnknown',
          'observed',
          'converged',
          'observationUnknown',
        ] as const
      ).map((key) => ({ key, count: publication[key] }))
    : []
  const previewCounts: readonly CountRow[] = preview
    ? Object.entries(preview.counts).map(([key, count]) => ({ key, count }))
    : []
  const sourceColumns: readonly TableColumn<SourceRow & { rowKey: string }>[] =
    [
      {
        key: 'kind',
        header: 'Source kind',
        primary: true,
        render: (s) => s.kind,
      },
      { key: 'freshness', header: 'Freshness', render: (s) => s.freshness },
      {
        key: 'collectedAt',
        header: 'Collected',
        render: (s) => (
          <Timestamp value={{ kind: 'rfc3339', value: s.collectedAt }} />
        ),
      },
      {
        key: 'acceptedAt',
        header: 'Accepted',
        render: (s) => (
          <Timestamp value={{ kind: 'rfc3339', value: s.acceptedAt }} />
        ),
      },
    ]
  return (
    <section aria-labelledby="group-assignments-heading">
      <ListPage
        title={<span id="group-assignments-heading">Group assignments</span>}
        description="Preview and publish what each group receives."
        about={
          <>
            <p>
              Groups are the one set of devices every assignment targets.
              Preview assignment targets across profiles, declarations,
              applications and update policies. Groups and enrolment profile
              roles determine targets.
            </p>
            <p>
              Publication accepts desired revisions. Delivery and device
              observation remain separate. Withdrawal does not uninstall an app,
              decrypt a disk or revoke credentials.
            </p>
          </>
        }
        actions={backToGroups}
        toolbarActions={
          <Button
            variant="secondary"
            disabled={busy || workloads.length === 0 || missingTarget}
            disabledReason={
              missingTarget
                ? 'Choose an include group, All devices, or an enrolment profile role for each workload.'
                : undefined
            }
            onClick={() => {
              invalidate()
              void run(async (current) => {
                const value = await api.preview(workloads)
                if (!current()) return
                const data = await api.previewPage(value.id)
                if (!current()) return
                setPreview(value)
                setTargetPage({ resource: 'preview', id: value.id, data })
              })
            }}
          >
            Preview targets
          </Button>
        }
        create={{
          label: 'Add workload',
          disabled: choices === null || busy || noSources,
          disabledReason: noSources
            ? 'No workloads are available to add.'
            : 'The assignment sources have not loaded.',
          dialog: ({ open, close }) =>
            choices === null ? null : (
              <AddWorkloadDialog
                open={open}
                close={close}
                choices={choices}
                canReadGroups={canReadGroups}
                full={workloads.length >= limits.workloads}
                onExisting={addExisting}
                onSource={addSource}
              />
            ),
        }}
      >
        {error && <p role="alert">{error}</p>}
        {!choices ? (
          error ? null : (
            <p role="status">Loading assignment sources…</p>
          )
        ) : (
          <>
            {!choices.complete && (
              <p role="status">
                The source collection is partial. Additional sources or devices
                are not shown.
              </p>
            )}
            <Table
              caption="Proposed assignments"
              columns={proposalColumns}
              rows={workloadRows}
              rowKey={(row) => row.id}
              empty={
                noSources ? (
                  <>
                    No workloads are available in this list.{' '}
                    {choices.complete
                      ? 'Create a configuration first.'
                      : 'Reload the page to check for more sources.'}
                    {hasCapability('fleet.read') ? (
                      <>
                        {' '}
                        <Link to={consoleHref('mdm-configuration')}>
                          Open configuration library
                        </Link>
                      </>
                    ) : null}
                  </>
                ) : (
                  'No workloads are proposed. Add a workload or revise a published assignment, then preview its targets.'
                )
              }
            />
            {owner && (
              <Panel>
                <h2>Enrolment profile roles</h2>
                <Table
                  caption="Enrolment profile roles"
                  columns={roleColumns}
                  rows={roleRows}
                  rowKey={(row) => row.id}
                  empty="No enrolled devices."
                />
                <p>
                  Classification is immutable for this issued profile.
                  Re-enrolment with another profile is a visible role
                  transition.
                </p>
              </Panel>
            )}
            {preview && (
              <Panel>
                <h2>Target preview</h2>
                {includesAll && (
                  <p>
                    This proposal includes All devices (macOS). Review the
                    counts before publishing. Excluded groups and device
                    exceptions still apply.
                  </p>
                )}
                <p>
                  As of{' '}
                  <Timestamp value={{ kind: 'rfc3339', value: preview.asOf }} />
                  . Expires{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: preview.expiresAt }}
                  />
                  . Refresh the preview if membership changes. Each workload is
                  counted separately.
                </p>
                <Table
                  caption="Target counts"
                  columns={countColumns}
                  rows={previewCounts}
                  rowKey={(row) => row.key}
                />
                {!preview.publishable && (
                  <p role="status">
                    Unknown or conflicting targets block publication. An Owner
                    may provide an audited override; unresolved targets retain
                    their prior desired state.
                  </p>
                )}
                {canPublish && (
                  <>
                    {owner && (
                      <label>
                        Audited override reason{' '}
                        <textarea
                          value={override}
                          maxLength={limits.reasonUtf8Bytes}
                          onChange={(event) => setOverride(event.target.value)}
                        />
                      </label>
                    )}
                    <Button
                      disabled={
                        busy ||
                        (!preview.publishable &&
                          (!owner || override.trim() === ''))
                      }
                      onClick={() =>
                        void run(async (current) => {
                          // A submission consumes this review, including its override.
                          // A stale proposal must be previewed again before another write.
                          setPreview(null)
                          setOverride('')
                          setTargetPage(null)
                          setDetail(null)
                          let value: api.Publication
                          try {
                            value = await api.publish(preview.id, override)
                          } catch {
                            if (current())
                              setError(
                                'Publication could not be confirmed. Check published assignments and preview the latest targets before trying again.',
                              )
                            return
                          }
                          if (!current()) return
                          setPublished(overlapTargets())
                          setPublication(value)
                          try {
                            const accepted = await api.publication(value.id)
                            if (current()) setPublication(accepted)
                          } catch {
                            if (current())
                              setError(
                                'Publication was accepted. The latest rollout counts could not be read. Refresh reconciliation to check progress.',
                              )
                          }
                        })
                      }
                    >
                      Publish desired revisions
                    </Button>
                  </>
                )}
              </Panel>
            )}
            {published.length > 0 && (
              <Panel>
                <h2>Overlapping settings</h2>
                <PublishedOverlapNotices workloads={published} />
              </Panel>
            )}
            {page && (
              <Panel>
                <h2>Individual target explanations</h2>
                <p>
                  {page.total} targets.{' '}
                  {page.complete
                    ? 'Complete page sequence.'
                    : 'More targets are available.'}
                </p>
                <Table
                  caption="Target explanations"
                  columns={targetColumns}
                  rows={targetRows}
                  rowKey={(row) => row.id}
                />
                {!page.complete && targetPage && (
                  <Button
                    variant="secondary"
                    disabled={busy}
                    onClick={() =>
                      void run(async (current) => {
                        const data = await (targetPage.resource === 'preview'
                          ? api.previewPage(targetPage.id, page.nextCursor)
                          : api.publicationPage(targetPage.id, page.nextCursor))
                        if (current()) setTargetPage({ ...targetPage, data })
                      })
                    }
                  >
                    Next target page
                  </Button>
                )}
              </Panel>
            )}
            {publication && (
              <Panel>
                <h2>Accepted rollout</h2>
                <p>
                  Publication{' '}
                  <IdentifierCopy
                    value={publication.id}
                    label="publication identifier"
                  />
                  . Desired acceptance does not establish delivery or
                  effectiveness.
                </p>
                <Table
                  caption="Rollout counts"
                  columns={countColumns}
                  rows={publicationCounts}
                  rowKey={(row) => row.key}
                />
                <Button
                  variant="secondary"
                  disabled={busy}
                  onClick={() =>
                    void run(async (current) => {
                      const accepted = await api.reconcile(publication.id)
                      if (!current()) return
                      const data = await api.publicationPage(publication.id)
                      if (!current()) return
                      setPublication(accepted)
                      setTargetPage({
                        resource: 'publication',
                        id: publication.id,
                        data,
                      })
                    })
                  }
                >
                  Refresh reconciliation
                </Button>
              </Panel>
            )}
          </>
        )}
      </ListPage>
      <CreateDialog
        open={editing !== undefined}
        dirty={
          editing !== undefined &&
          !workloads.some(
            (item) => item.id === editing.id && sameTargets(item, editing),
          )
        }
        title={
          editing === undefined
            ? 'Edit workload'
            : `Edit ${workloadName(editing)}`
        }
        submitLabel="Done"
        onSubmit={() => {
          if (editing && !workloads.includes(editing)) {
            invalidate()
            setWorkloads((current) =>
              current.map((item) => (item.id === editing.id ? editing : item)),
            )
          }
          setEditing(undefined)
        }}
        onClose={() => setEditing(undefined)}
      >
        {editing !== undefined && (
          <>
            <label>
              Enrolment profile role{' '}
              <NativeSelect
                aria-label="Enrolment profile role"
                value={editing.roles.length === 1 ? editing.roles[0] : ''}
                onChange={(event) =>
                  update({
                    roles: event.target.value ? [event.target.value] : [],
                  })
                }
              >
                <option value="">All classified profiles</option>
                <option value="laptop">Laptop</option>
                <option value="server">Unattended server</option>
              </NativeSelect>
            </label>
            {builtIn !== undefined && (
              <label>
                <input
                  type="checkbox"
                  checked={editing.includeGroups.includes(builtIn.id)}
                  onChange={(event) =>
                    update({
                      includeGroups: event.target.checked ? [builtIn.id] : [],
                    })
                  }
                />{' '}
                {builtIn.name}
              </label>
            )}
            {!editing.includeGroups.includes(api.allMacOSDevices) && (
              <EntityPicker
                id={`include-groups-${editing.id}`}
                label="Include groups"
                entityKind="group"
                options={withUnlistedSelections(
                  groupOptions,
                  'group',
                  editing.includeGroups,
                )}
                selectedIdentifiers={editing.includeGroups}
                onChange={(ids) => update({ includeGroups: [...ids] })}
                validateIdentifier={validateUUIDIdentifier}
                allowPaste={false}
                emptyMessage="No groups are available. Create one under Devices > Groups."
              />
            )}
            <EntityPicker
              id={`exclude-groups-${editing.id}`}
              label="Exclude groups"
              entityKind="group"
              options={withUnlistedSelections(
                groupOptions,
                'group',
                editing.excludeGroups,
              )}
              selectedIdentifiers={editing.excludeGroups}
              onChange={(ids) => update({ excludeGroups: [...ids] })}
              validateIdentifier={validateUUIDIdentifier}
              allowPaste={false}
              emptyMessage="No groups are available. Create one under Devices > Groups."
            />
            <fieldset>
              <legend>Per-device exceptions</legend>
              <EntityPicker
                id={`include-devices-${editing.id}`}
                label="Always include devices"
                entityKind="device"
                options={withUnlistedSelections(
                  deviceOptions,
                  'device',
                  splitExceptions(editing.exceptions).include,
                )}
                selectedIdentifiers={
                  splitExceptions(editing.exceptions).include
                }
                onChange={(ids) =>
                  update({
                    exceptions: joinExceptions(
                      ids,
                      splitExceptions(editing.exceptions).exclude.filter(
                        (id) => !ids.includes(id),
                      ),
                    ),
                  })
                }
                validateIdentifier={validateUUIDIdentifier}
                allowPaste={false}
              />
              <EntityPicker
                id={`exclude-devices-${editing.id}`}
                label="Always exclude devices"
                entityKind="device"
                options={withUnlistedSelections(
                  deviceOptions,
                  'device',
                  splitExceptions(editing.exceptions).exclude,
                )}
                selectedIdentifiers={
                  splitExceptions(editing.exceptions).exclude
                }
                onChange={(ids) =>
                  update({
                    exceptions: joinExceptions(
                      splitExceptions(editing.exceptions).include.filter(
                        (id) => !ids.includes(id),
                      ),
                      ids,
                    ),
                  })
                }
                validateIdentifier={validateUUIDIdentifier}
                allowPaste={false}
              />
            </fieldset>
          </>
        )}
      </CreateDialog>
      <Dialog
        open={detail !== null}
        title={detail === null ? 'Target' : `${detailLabel}: ${detail.class}`}
        onClose={() => setDetail(null)}
        actions={
          <Button variant="secondary" onClick={() => setDetail(null)}>
            Close
          </Button>
        }
      >
        {detail !== null && (
          <>
            <p>
              {kindLabel(detail.kind)}: {detail.delta}.
            </p>
            <dl>
              <dt>Previous revision</dt>
              <dd>
                {detail.previousRevision ? (
                  <IdentifierCopy
                    value={detail.previousRevision}
                    label="previous revision identifier"
                  />
                ) : (
                  'none'
                )}
              </dd>
              <dt>Desired revision</dt>
              <dd>
                {detail.desiredRevision ? (
                  <IdentifierCopy
                    value={detail.desiredRevision}
                    label="desired revision identifier"
                  />
                ) : (
                  'none'
                )}
              </dd>
              {detail.authorityId && (
                <>
                  <dt>Accepted grant</dt>
                  <dd>
                    <IdentifierCopy
                      value={detail.authorityId}
                      label="accepted grant identifier"
                    />{' '}
                    {detail.authorityCurrent
                      ? 'Current target authority.'
                      : 'Historical authority.'}
                  </dd>
                  <dt>Effective acceptance</dt>
                  <dd>
                    {detail.effectiveRevisionId ? (
                      <IdentifierCopy
                        value={detail.effectiveRevisionId}
                        label="effective acceptance identifier"
                      />
                    ) : (
                      'none'
                    )}
                  </dd>
                </>
              )}
            </dl>
            <h3>Reasons</h3>
            <ul>
              {detail.reasons.map((r, i) => {
                const group = canReadGroups
                  ? choices?.groups.find(({ id }) => id === r.sourceId)
                  : undefined
                const named =
                  group ?? sources.find(({ id }) => id === r.sourceId)
                return (
                  <li key={`${r.code}-${i}`}>
                    {r.detail}
                    {named === undefined ? null : (
                      <>
                        {' '}
                        {group === undefined ? 'Source' : 'Group'}: {named.name}
                        .
                      </>
                    )}
                    {r.sourceId || r.revision ? (
                      <details>
                        <summary>Evidence references</summary>
                        {r.sourceId ? (
                          <IdentifierCopy
                            value={r.sourceId}
                            label="source identifier"
                          />
                        ) : null}
                        {r.revision ? (
                          <IdentifierCopy
                            value={r.revision}
                            label="revision identifier"
                          />
                        ) : null}
                      </details>
                    ) : null}
                  </li>
                )
              })}
            </ul>
            <Table
              caption="Target sources"
              columns={sourceColumns}
              rows={detail.sources.map((s) => ({
                ...s,
                rowKey: `${s.kind}-${s.id}`,
              }))}
              rowKey={(s) => s.rowKey}
            />
            <p>
              Delivery: {detail.delivery ?? 'unknown'}. Observed:{' '}
              {detail.observation}. {detail.observationReason}{' '}
              {detail.withdrawalMeaning}
            </p>
          </>
        )}
      </Dialog>
    </section>
  )
}
