import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { Link, useLocation } from 'react-router'
import { OwnerApiError } from '../../admin-api'
import { catalogueRefusal } from './delivery-route-presentation'
import {
  Button,
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  Field,
  IdentifierCopy,
  Table,
  Timestamp,
  Badge,
} from '../../components'
import { consoleHref } from '../../lib/console-links'
import { groupDetailPath } from '../fleet-groups/group-model'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { useGroupDirectory } from '../library-assignments/use-group-directory'
import {
  packageDeliveryHref,
  queuedCommandText,
  verificationText,
} from '../mdm-package-delivery/PackageDeliverySection'
import { GitAssignmentProposal } from '../code-ownership/GitAssignmentProposal'
import { OwnershipSummary } from '../code-ownership/ownership'
import { OwnershipSuspension } from '../code-ownership/suspension'
import { AccessMessage } from '../access/access-presentation'
import { targetSummary } from './assignment-presentation'
import { ScriptStepsCell } from './ScriptStepsCell'
import {
  appendReconcilePage,
  appendStatusPage,
  retryCatalogueAssignment,
  type ReconcileProgress,
} from './assignment-pages'
import { updateTimingDays } from './package-catalogue-api'
import type {
  AssignmentMode,
  AssignmentTargetKind,
  CatalogueAssignment,
  CatalogueAssignments,
  CatalogueAssignmentStatus,
  CatalogueAttempt,
  CatalogueItem,
  CatalogueRevision,
  CatalogueTargetStatus,
  CuratedTitle,
  PackageCatalogueAPI,
  VersionPolicy,
} from './package-catalogue-api'

// Standing assignments of a catalogue item and what each assigned Mac reports
// (issue 1132 AC4, AC5). The desired revision, the queued command, the Mac's
// acknowledgement and the version inventory observed are separate facts.
// Acknowledged never reads as installed.

export function assignmentFailure(error: unknown, creating = false): string {
  const refusal = catalogueRefusal(error)
  if (refusal !== null) return refusal
  const status = error instanceof OwnerApiError ? error.status : null
  const cause = error instanceof OwnerApiError ? error.failure?.cause : null
  if (
    status === 409 &&
    cause?.kind === 'http-status' &&
    cause.code === 'prerequisite-cycle'
  )
    return 'Those catalogue items would depend on one another. Choose a different prerequisite. Nothing changed.'
  if (
    status === 409 &&
    cause?.kind === 'http-status' &&
    cause.code === 'assignment-limit'
  )
    return 'This item already has the most live assignments this server allows. Withdraw one first. Nothing changed.'
  if (
    status === 409 &&
    cause?.kind === 'http-status' &&
    cause.code === 'unsupported-update-owner'
  )
    return cause.reason === 'vendor-self-update'
      ? 'This app has a vendor updater. New assignments cannot use Update only, a release delay or an update deadline. Nothing changed.'
      : 'The provider that owns updates for this title does not honour this policy. Nothing changed.'
  if (
    status === 409 &&
    cause?.kind === 'http-status' &&
    cause.code === 'code-owned'
  )
    return 'Git manages this assignment. Change it in Git, or ask an Owner or Admin to suspend its code ownership. Nothing changed.'
  switch (status) {
    case 400:
      return creating
        ? 'The assignment details were invalid. Check the target and minimum macOS version. Use numbers separated by dots, such as 26.1, or leave the version blank. Nothing changed.'
        : 'The assignment request was invalid. Refresh the item and choose the assignment again. Nothing changed.'
    case 401:
      return 'Your session ended. Sign in again. Nothing changed.'
    case 403:
      return 'You need permission to start operations. Ask an Owner or Admin to check your access. Nothing changed.'
    case 404:
      return 'The server could not find the item or one of its targets, prerequisites or revisions. Refresh the catalogue and check your selections. Nothing changed.'
    case 409:
      return creating
        ? 'The target may already have a different assignment, or the chosen revision may be unapproved or retired. Check the existing assignment and select an approved revision before trying again. Nothing changed.'
        : 'The assignment or delivery state has changed. Refresh the item and check its current status before trying again.'
    case 503:
      return 'Catalogue delivery is not enabled on this server. Nothing was queued.'
    default:
      return 'The outcome is unknown. Refresh to see the current state.'
  }
}

/** One delivery attempt in operator words. */
export function latestDeliveryText(attempt: CatalogueAttempt): string {
  const { queued, acknowledgement } = attempt.delivery
  const acknowledged =
    acknowledgement.state === 'acknowledged'
      ? 'Acknowledged, which is not installation'
      : acknowledgement.state === 'refused'
        ? `Refused by the Mac (${acknowledgement.deviceStatus ?? 'command failed'})`
        : 'Not yet acknowledged'
  const summary = `Attempt ${attempt.number} (${attempt.reason}): ${queuedCommandText(queued.command)}. ${acknowledged}.`
  // The generic delivery can match either version field. Only the assignment
  // state and inventory columns can confirm the title's selected version.
  if (attempt.failureReason !== null)
    return `${summary} ${attempt.failureReason}`
  if (
    attempt.outcome === 'refused' ||
    attempt.delivery.verification.state === 'installed'
  )
    return summary
  return `${summary} ${verificationText(attempt.delivery)}.`
}

type PendingLoad = { readonly kind: 'loading' } | { readonly kind: 'failed' }

type Load<T> = PendingLoad | { readonly kind: 'ready'; readonly value: T }

type StatusLoad =
  | PendingLoad
  | {
      readonly kind: 'ready'
      readonly value: CatalogueAssignmentStatus
      readonly snapshot: number
    }

interface AssignForm {
  readonly targetKind: AssignmentTargetKind
  readonly targetId: string
  readonly versionPolicy: VersionPolicy
  readonly revisionId: string
  readonly mode: AssignmentMode
  readonly releaseDelayDays: string
  readonly deadlineDays: string
  readonly prerequisiteItemId: string
  readonly minimumOsVersion: string
}

const emptyForm: AssignForm = {
  targetKind: 'group',
  targetId: '',
  versionPolicy: 'follow-approved',
  revisionId: '',
  mode: 'required',
  releaseDelayDays: '0',
  deadlineDays: '0',
  prerequisiteItemId: '',
  minimumOsVersion: '',
}

/** Withdraw, or why Git's ownership means the console cannot. */
export function AssignmentWithdrawal({
  assignment,
  target,
  canAssign,
  busy,
  onWithdraw,
  onSuspended,
}: {
  readonly assignment: CatalogueAssignment
  readonly target: string
  readonly canAssign: boolean
  readonly busy: boolean
  readonly onWithdraw: () => void
  readonly onSuspended: () => Promise<void>
}) {
  const { id, ownership } = assignment
  return (
    <>
      {ownership === undefined ? null : (
        <>
          <OwnershipSummary ownership={ownership} />
          {ownership.state === 'code-owned' && (
            <GitAssignmentProposal
              key={id}
              resource="package-assignments"
              id={id}
            />
          )}
          <OwnershipSuspension
            resourceClass="package_assignment"
            resourceId={id}
            ownership={ownership}
            onSuspended={onSuspended}
          />
        </>
      )}
      {canAssign && ownership?.state !== 'code-owned' ? (
        <Button variant="secondary" disabled={busy} onClick={onWithdraw}>
          Withdraw
          <span className="sr-only"> assignment to {target}</span>
        </Button>
      ) : null}
    </>
  )
}

const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

export function CatalogueAssignmentsSection({
  api,
  itemId,
  itemName,
  targetBundleIdentifier,
  curatedTitles,
  revisions,
  catalogueItems: itemChoices,
  catalogueItemsComplete: itemChoicesComplete = false,
  canAssign,
  canRetry = canAssign,
  scoped = false,
  canReadScriptOutput = false,
  itemRetired = false,
  waitingForPromotion = false,
  refreshes = 0,
}: {
  readonly api: PackageCatalogueAPI
  readonly itemId: string
  readonly itemName: string
  readonly targetBundleIdentifier: string
  readonly curatedTitles: readonly CuratedTitle[]
  readonly revisions: readonly CatalogueRevision[]
  readonly catalogueItems?: readonly CatalogueItem[]
  readonly catalogueItemsComplete?: boolean
  readonly canAssign: boolean
  readonly canRetry?: boolean
  readonly scoped?: boolean
  readonly canReadScriptOutput?: boolean
  readonly itemRetired?: boolean
  readonly waitingForPromotion?: boolean
  readonly refreshes?: number
}) {
  const { pathname, search } = useLocation()
  const returnContext = { returnTo: `${pathname}${search}` }
  const catalogueItems = itemChoices ?? []
  const catalogueItemsComplete =
    itemChoices !== undefined && itemChoicesComplete
  const formId = useId()
  const directory = useGroupDirectory()
  const [withdrawing, setWithdrawing] = useState<CatalogueAssignment | null>(
    null,
  )
  const [assignments, setAssignments] = useState<Load<CatalogueAssignments>>({
    kind: 'loading',
  })
  const [status, setStatus] = useState<StatusLoad>({
    kind: 'loading',
  })
  const [form, setForm] = useState<AssignForm>(emptyForm)
  const [busy, setBusy] = useState(false)
  const [progress, setProgress] = useState<ReconcileProgress | null>(null)
  const [message, setMessage] = useState<{
    readonly text: string
    readonly failed: boolean
  } | null>(null)
  const active = useRef(true)
  const latestRead = useRef(0)
  const load = useCallback(async () => {
    if (!active.current) return
    const snapshot = ++latestRead.current
    const [list, read] = await Promise.allSettled([
      scoped
        ? Promise.resolve({ items: [], truncated: false })
        : api.readAssignments(itemId),
      api.readStatus(itemId),
    ])
    // An operator refresh can finish after the read following a mutation.
    if (snapshot !== latestRead.current) return
    setAssignments(
      list.status === 'fulfilled'
        ? { kind: 'ready', value: list.value }
        : { kind: 'failed' },
    )
    setStatus(
      read.status === 'fulfilled'
        ? { kind: 'ready', value: read.value, snapshot }
        : { kind: 'failed' },
    )
  }, [api, itemId, scoped])
  useEffect(() => {
    active.current = true
    void Promise.resolve().then(() => load())
    return () => {
      active.current = false
      latestRead.current += 1
    }
  }, [load, refreshes])
  // Groups are chosen by name. An ID is typed only for an enrolment, or when the
  // group list could not be read whole.
  const groups =
    directory.kind === 'loaded' ? directory.directory.groups : undefined
  const groupNames = new Map(groups?.map((group) => [group.id, group.name]))
  const groupChoices =
    form.targetKind === 'group' &&
    (directory.kind === 'loading' ||
      (directory.kind === 'loaded' && directory.directory.complete))
  const targetName = (row: CatalogueAssignment) =>
    row.targetKind === 'group'
      ? `group ${groupNames.get(row.targetId) ?? row.targetId}`
      : `enrolment ${row.targetId}`
  const appNames = new Map(
    catalogueItems.map((item) => [item.id, item.displayName]),
  )
  const appName = (id: string) => appNames.get(id) ?? `catalogue item ${id}`
  const approved = revisions.filter(
    (revision) => revision.approval !== null && revision.retiredAt === null,
  )
  const revisionById = new Map(revisions.map((row) => [row.id, row]))
  const retiredRevision = (id: string | null) =>
    id !== null && revisionById.get(id)?.retiredAt != null
  const disabledAssignment = (row: CatalogueAssignment) =>
    itemRetired || retiredRevision(row.revisionId)
  const waitingAssignment = (row: CatalogueAssignment) =>
    row.versionPolicy === 'follow-approved' && waitingForPromotion
  const canQueue = canAssign && !itemRetired
  const canRetryMac = canRetry && !itemRetired
  // Like the server's policy check, ownership follows the app bundle, not
  // the installer identity required for reviewed release downloads.
  const reviewedTitle = curatedTitles.find(
    (title) => title.targetBundleIdentifier === targetBundleIdentifier,
  )
  const vendorUpdater = reviewedTitle?.nonFeed?.updateOwner === 'vendor'
  const provider = reviewedTitle?.releaseSource?.updateOwner
  const unsupportedPolicy =
    (vendorUpdater || (provider !== undefined && provider !== 'native')) &&
    (form.mode !== 'required' ||
      Number(form.releaseDelayDays) !== 0 ||
      Number(form.deadlineDays) !== 0)
  const approvedSelection = approved.some((row) => row.id === form.revisionId)
  const act = async (
    work: () => Promise<string>,
    onFailure = assignmentFailure,
  ) => {
    if (busy) return
    setBusy(true)
    try {
      setMessage({ text: await work(), failed: false })
    } catch (error) {
      setMessage({ text: onFailure(error), failed: true })
    } finally {
      setBusy(false)
      void load()
    }
  }
  const assign = () => {
    if (unsupportedPolicy) return
    const targetId = form.targetId.trim().toLowerCase()
    const prerequisiteItemId = form.prerequisiteItemId.trim().toLowerCase()
    const minimumOsVersion = form.minimumOsVersion.trim()
    if (!uuidPattern.test(targetId)) {
      setMessage({
        text: groupChoices
          ? 'Choose the group to assign to.'
          : 'Enter the enrolment or group ID to assign to.',
        failed: true,
      })
      return
    }
    if (form.versionPolicy === 'fixed' && !approvedSelection) {
      setMessage({ text: 'Choose the approved revision to pin.', failed: true })
      return
    }
    if (prerequisiteItemId !== '' && !uuidPattern.test(prerequisiteItemId)) {
      setMessage({
        text: 'Enter the prerequisite catalogue item ID.',
        failed: true,
      })
      return
    }
    const releaseDelayDays = Number(form.releaseDelayDays)
    const deadlineDays = Number(form.deadlineDays)
    if (
      [releaseDelayDays, deadlineDays].some(
        (days) =>
          !Number.isSafeInteger(days) || days < 0 || days > updateTimingDays,
      )
    ) {
      setMessage({
        text: `Enter whole days from 0 to ${updateTimingDays}.`,
        failed: true,
      })
      return
    }
    void act(
      async () => {
        await api.assign(itemId, {
          targetKind: form.targetKind,
          targetId,
          versionPolicy: form.versionPolicy,
          mode: form.mode,
          releaseDelayDays,
          deadlineDays,
          ...(form.versionPolicy === 'fixed'
            ? { revisionId: form.revisionId }
            : {}),
          ...(prerequisiteItemId === '' ? {} : { prerequisiteItemId }),
          ...(minimumOsVersion === '' ? {} : { minimumOsVersion }),
        })
        setForm(emptyForm)
        return `${itemName} is assigned. Reconcile to queue deliveries.`
      },
      (error) => assignmentFailure(error, true),
    )
  }
  // Each reconcile request evaluates one page of assigned Macs; Continue
  // carries on from where the last page stopped.
  const reconcile = (from: ReconcileProgress | null) =>
    void act(async () => {
      const result = await api.reconcile(itemId, from?.nextAfter ?? undefined)
      const totals = appendReconcilePage(from, result)
      setProgress(totals.nextAfter === null ? null : totals)
      const summary = `Reconciled ${totals.reconciled} Mac${totals.reconciled === 1 ? '' : 's'}: ${totals.queued} deliver${totals.queued === 1 ? 'y' : 'ies'} queued, ${totals.inventoryRequested} inventory request${totals.inventoryRequested === 1 ? '' : 's'} sent${totals.failed > 0 ? `, ${totals.failed} could not be reconciled and need another attempt` : ''}.`
      return totals.nextAfter === null
        ? summary
        : `${summary} More assigned Macs remain: continue to reconcile them.`
    })
  const showMore = async () => {
    if (busy || status.kind !== 'ready' || status.value.nextAfter === null)
      return
    const current = status
    // The cursor belongs to the displayed snapshot, not a refresh in flight.
    const isCurrent = () =>
      active.current && current.snapshot === latestRead.current
    setBusy(true)
    try {
      const page = await api.readStatus(itemId, status.value.nextAfter)
      if (isCurrent())
        setStatus((shown) =>
          shown === current
            ? { ...current, value: appendStatusPage(current.value, page) }
            : shown,
        )
    } catch (error) {
      if (isCurrent())
        setMessage({ text: assignmentFailure(error), failed: true })
    } finally {
      setBusy(false)
    }
  }
  const retryMessage = (reset: number) =>
    reset === 0
      ? 'No delivery budgets needed a reset.'
      : `Reset the delivery budget for ${reset} Mac${reset === 1 ? '' : 's'}. Reconciliation will take it from here.`
  const retryDelivery = (deliveryId: string) =>
    void act(async () =>
      retryMessage(await api.retryDeliveries(itemId, [deliveryId])),
    )
  const retryScript = (stepId: string) =>
    void act(async () =>
      (await api.retryScriptStep(itemId, stepId))
        ? 'The script may run again. It waits for new inventory from the Mac. The package is not sent again if it is already installed.'
        : 'That script no longer needs a retry.',
    )
  const retryAssignment = (assignmentId: string) =>
    void act(
      async () =>
        retryMessage(await retryCatalogueAssignment(api, itemId, assignmentId)),
      () =>
        'Retry failed did not finish. Some budgets may have been reset. Check the refreshed status before trying again.',
    )
  const deliveryAvailable =
    status.kind === 'ready' && status.value.delivery === 'available'
  const describePolicy = (row: CatalogueAssignment) => {
    const version =
      row.versionPolicy === 'follow-approved'
        ? 'Follows the promoted revision'
        : `Fixed to revision ${row.revisionId === null ? '' : (revisionById.get(row.revisionId)?.number ?? row.revisionId)}`
    const mode = row.mode === 'update-only' ? 'Update only' : 'Required'
    return `${mode}. ${version}. Delay: ${row.releaseDelayDays} days. ${row.deadlineDays === 0 ? 'No update deadline' : `Update due after ${row.deadlineDays} days`}.`
  }
  return (
    <section aria-label={`Assignments of ${itemName}`}>
      {!scoped && (
        <>
          <h3 id="signed-package-assignments">Assignments</h3>
          {assignments.kind === 'loading' ? (
            <DataLoadingState label="Loading assignments" rows={2} />
          ) : assignments.kind === 'failed' ? (
            <DataErrorState
              subject="assignments"
              unchanged="Nothing is shown until they load."
              action={
                <Button variant="secondary" onClick={() => void load()}>
                  Retry the assignments
                </Button>
              }
            />
          ) : (
            <Table
              caption={`Assignments of ${itemName}`}
              rows={assignments.value.items}
              rowKey={(row) => row.id}
              empty="Not assigned to any Mac or group."
              layout="cards"
              columns={[
                {
                  key: 'targetKind',
                  header: 'Target',
                  primary: true,
                  render: (row: CatalogueAssignment) => (
                    <>
                      {row.targetKind === 'group' ? (
                        <>
                          Group{' '}
                          <Link to={groupDetailPath(row.targetId)}>
                            {groupNames.get(row.targetId) ?? row.targetId}
                          </Link>
                        </>
                      ) : (
                        <Link
                          to={consoleHref('mdm-enrolment-detail', {
                            enrolmentId: row.targetId,
                          })}
                        >
                          Enrolment
                        </Link>
                      )}{' '}
                      <IdentifierCopy
                        value={row.targetId}
                        label={
                          row.targetKind === 'group'
                            ? 'group ID'
                            : 'enrolment ID'
                        }
                      />
                    </>
                  ),
                },
                {
                  key: 'versionPolicy',
                  header: 'Version',
                  render: describePolicy,
                },
                {
                  key: 'prerequisiteItemId',
                  header: 'Prerequisites',
                  render: (row: CatalogueAssignment) =>
                    [
                      row.prerequisiteItemId === undefined
                        ? null
                        : `${appName(row.prerequisiteItemId)} installed`,
                      row.minimumOsVersion === undefined
                        ? null
                        : `macOS ${row.minimumOsVersion} or later`,
                    ]
                      .filter(Boolean)
                      .join('; ') || 'None',
                },
                {
                  key: 'createdAt',
                  header: 'Assigned',
                  render: (row: CatalogueAssignment) => (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: row.createdAt }}
                    />
                  ),
                },
                {
                  key: 'id',
                  header: 'State',
                  render: (row: CatalogueAssignment) =>
                    row.withdrawnAt !== null ? (
                      <>
                        Withdrawn{' '}
                        <Timestamp
                          value={{ kind: 'rfc3339', value: row.withdrawnAt }}
                        />
                      </>
                    ) : (
                      <>
                        {disabledAssignment(row) ? (
                          <Badge tone="neutral">Disabled by retirement</Badge>
                        ) : waitingAssignment(row) ? (
                          <Badge tone="neutral">Waiting for promotion</Badge>
                        ) : !canAssign ? (
                          'Live'
                        ) : null}
                        {canQueue &&
                        deliveryAvailable &&
                        !disabledAssignment(row) &&
                        !waitingAssignment(row) ? (
                          <Button
                            variant="secondary"
                            disabled={busy}
                            onClick={() => retryAssignment(row.id)}
                          >
                            Retry failed
                            <span className="sr-only">
                              {' '}
                              deliveries for {targetName(row)}
                            </span>
                          </Button>
                        ) : null}
                        <AssignmentWithdrawal
                          assignment={row}
                          target={targetName(row)}
                          canAssign={canAssign}
                          busy={busy}
                          onWithdraw={() => setWithdrawing(row)}
                          onSuspended={load}
                        />
                      </>
                    ),
                },
              ]}
            />
          )}
        </>
      )}
      {message === null ? null : (
        <AccessMessage failed={message.failed}>{message.text}</AccessMessage>
      )}
      {canQueue && !scoped ? (
        <form
          aria-label={`Assign ${itemName}`}
          onSubmit={(event) => {
            event.preventDefault()
            assign()
          }}
        >
          <h4>Assign {itemName}</h4>
          <Field id={`${formId}-kind`} label="Assign to">
            <NativeSelect
              value={form.targetKind}
              onChange={(event) =>
                setForm({
                  ...form,
                  targetKind: event.target.value as AssignmentTargetKind,
                  targetId: '',
                })
              }
            >
              <option value="group">A device group</option>
              <option value="enrolment">One Mac enrolment</option>
            </NativeSelect>
          </Field>
          {groupChoices ? (
            <Field id={`${formId}-target`} label="Device group">
              <NativeSelect
                value={form.targetId}
                disabled={groups === undefined}
                onChange={(event) =>
                  setForm({ ...form, targetId: event.target.value })
                }
              >
                <option value="">
                  {groups === undefined ? 'Loading groups' : 'Choose a group'}
                </option>
                {(groups ?? []).map((group) => (
                  <option key={group.id} value={group.id}>
                    {group.name}
                  </option>
                ))}
              </NativeSelect>
            </Field>
          ) : (
            <Field
              id={`${formId}-target`}
              label={form.targetKind === 'group' ? 'Group ID' : 'Enrolment ID'}
              hint={
                form.targetKind === 'group'
                  ? "The ID at the end of the group's address in the console."
                  : "The ID at the end of the enrolment's address in the console."
              }
            >
              <input
                value={form.targetId}
                onChange={(event) =>
                  setForm({ ...form, targetId: event.target.value })
                }
                autoComplete="off"
                spellCheck={false}
              />
            </Field>
          )}
          <Field id={`${formId}-policy`} label="Version">
            <NativeSelect
              value={form.versionPolicy}
              onChange={(event) =>
                setForm({
                  ...form,
                  versionPolicy: event.target.value as VersionPolicy,
                  revisionId: '',
                })
              }
            >
              <option value="follow-approved">
                Follow the promoted revision
              </option>
              <option value="fixed">Pin one approved revision</option>
            </NativeSelect>
          </Field>
          {form.versionPolicy === 'fixed' ? (
            <Field id={`${formId}-revision`} label="Approved revision">
              <NativeSelect
                value={approvedSelection ? form.revisionId : ''}
                onChange={(event) =>
                  setForm({ ...form, revisionId: event.target.value })
                }
              >
                <option value="">Choose a revision</option>
                {approved.map((revision) => (
                  <option key={revision.id} value={revision.id}>
                    Revision {revision.number}, version {revision.targetVersion}
                  </option>
                ))}
              </NativeSelect>
            </Field>
          ) : null}
          {vendorUpdater ? (
            <p>
              This app has a documented vendor updater. For new assignments,
              choose Required and leave the release delay and update deadline at
              0. Saved assignments are unchanged.
            </p>
          ) : provider === undefined || provider === 'native' ? null : (
            <p>
              {provider === 'vendor'
                ? 'The vendor owns updates for this app.'
                : 'Another provider owns updates for this app.'}{' '}
              To assign it, choose Required and set both the release delay and
              update deadline to 0.
            </p>
          )}
          <Field
            id={`${formId}-mode`}
            label="Assignment mode"
            hint="Update only skips Macs where fresh inventory shows the app is absent."
          >
            <NativeSelect
              value={form.mode}
              onChange={(event) =>
                setForm({ ...form, mode: event.target.value as AssignmentMode })
              }
            >
              <option value="required">Required</option>
              <option value="update-only">Update only</option>
            </NativeSelect>
          </Field>
          <Field
            id={`${formId}-release-delay`}
            label="Release delay (days)"
            hint="Counts from approval of the pinned revision or promotion of the followed release. The deadline never bypasses this delay or substitutes an older release."
          >
            <input
              type="number"
              min={0}
              max={updateTimingDays}
              value={form.releaseDelayDays}
              onChange={(event) =>
                setForm({ ...form, releaseDelayDays: event.target.value })
              }
            />
          </Field>
          <Field
            id={`${formId}-deadline`}
            label="Update deadline (days)"
            hint="Starts when reconciliation first finds an eligible update is needed. Later releases do not restart it. Before it is due, BrewMDM waits if the app was reported running or there is no current process observation. Once due, it can send the eligible update on the next Mac connection, without force-quitting the app. Enter 0 for no deadline or process hold."
          >
            <input
              type="number"
              min={0}
              max={updateTimingDays}
              value={form.deadlineDays}
              onChange={(event) =>
                setForm({ ...form, deadlineDays: event.target.value })
              }
            />
          </Field>
          <Field
            id={`${formId}-prerequisite-item`}
            label={
              catalogueItemsComplete
                ? 'Required catalogue app'
                : 'Required catalogue item ID'
            }
            hint={
              catalogueItemsComplete
                ? 'Optional. The Mac must already have this app. Assign it separately if needed.'
                : 'Optional. Copy the ID from the required app’s catalogue details. Assign it separately if needed.'
            }
          >
            {catalogueItemsComplete ? (
              <NativeSelect
                value={form.prerequisiteItemId}
                onChange={(event) =>
                  setForm({ ...form, prerequisiteItemId: event.target.value })
                }
              >
                <option value="">No required app</option>
                {catalogueItems
                  .filter((item) => item.id !== itemId)
                  .map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.displayName}
                    </option>
                  ))}
              </NativeSelect>
            ) : (
              <input
                value={form.prerequisiteItemId}
                onChange={(event) =>
                  setForm({ ...form, prerequisiteItemId: event.target.value })
                }
                spellCheck={false}
              />
            )}
          </Field>
          <Field
            id={`${formId}-minimum-os`}
            label="Minimum macOS version"
            hint="Optional. Enter a version such as 26.1."
          >
            <input
              value={form.minimumOsVersion}
              onChange={(event) =>
                setForm({ ...form, minimumOsVersion: event.target.value })
              }
              pattern="[0-9]+(\.[0-9]+)*"
              spellCheck={false}
            />
          </Field>
          <Button
            variant="secondary"
            type="submit"
            disabled={
              busy ||
              unsupportedPolicy ||
              (form.versionPolicy === 'fixed' && !approvedSelection)
            }
          >
            Assign
          </Button>
        </form>
      ) : null}
      <h3 id="signed-package-results">Delivery results on assigned Macs</h3>
      <p>
        Intended versions come from the assignment. Observed versions come from
        Mac MDM inventory for this item's configured app bundle and version
        field, not from the installer identifier or Homebrew.
      </p>
      {status.kind === 'loading' ? (
        <DataLoadingState label="Loading assignment status" rows={2} />
      ) : status.kind === 'failed' ? (
        <DataErrorState
          subject="assignment status"
          unchanged="Nothing is shown until it loads."
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Retry the assignment status
            </Button>
          }
        />
      ) : (
        <>
          {status.value.delivery === 'unavailable' ? (
            <AccessMessage failed={false}>
              Catalogue delivery is not enabled on this server yet, so nothing
              is queued to Macs. Assignments and their status can still be read.
            </AccessMessage>
          ) : canQueue ? (
            <>
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => reconcile(null)}
              >
                Reconcile now
              </Button>
              {progress === null ? null : (
                <Button
                  variant="secondary"
                  disabled={busy}
                  onClick={() => reconcile(progress)}
                >
                  Continue reconciling the next Macs
                </Button>
              )}
            </>
          ) : null}
          <Table
            caption={`Status of ${itemName} on assigned Macs`}
            rows={status.value.targets}
            rowKey={(row) => row.enrolmentId}
            empty="No Mac is assigned this item."
            layout="cards"
            columns={[
              {
                key: 'enrolmentId',
                header: 'Enrolment',
                primary: true,
                render: (row: CatalogueTargetStatus) => (
                  <Link
                    className="ui-machine-value"
                    to={deviceRecordHref(
                      'enrolment',
                      row.enrolmentId,
                      'software',
                      returnContext,
                    )}
                  >
                    {row.enrolmentId}
                  </Link>
                ),
              },
              {
                key: 'desired',
                header: 'Intended version',
                render: (row: CatalogueTargetStatus) =>
                  row.desired === null
                    ? 'None'
                    : `Version ${row.desired.targetVersion} (revision ${row.desired.revisionNumber})`,
              },
              {
                key: 'state',
                header: 'State',
                render: (row: CatalogueTargetStatus) => (
                  <>
                    {targetSummary(row, appName)}
                    {row.releaseReadyAt === undefined ? null : (
                      <div>
                        Release delay ends:{' '}
                        <Timestamp
                          value={{ kind: 'rfc3339', value: row.releaseReadyAt }}
                        />
                      </div>
                    )}
                    {row.deadlineAt === undefined ? null : (
                      <div>
                        {row.overdue ? 'Update overdue since:' : 'Update due:'}{' '}
                        <Timestamp
                          value={{ kind: 'rfc3339', value: row.deadlineAt }}
                        />
                      </div>
                    )}
                    {row.prerequisite?.observedAt === undefined ? null : (
                      <>
                        {' '}
                        Last report:{' '}
                        <Timestamp
                          value={{
                            kind: 'rfc3339',
                            value: row.prerequisite.observedAt,
                          }}
                        />
                        .
                      </>
                    )}
                  </>
                ),
              },
              {
                key: 'observation',
                header: 'Observed by inventory',
                render: (row: CatalogueTargetStatus) => {
                  const inventory =
                    row.appReporting?.installedInventory ?? row.observation
                  if (inventory.observedAt === null)
                    return 'No current inventory'
                  return (
                    <>
                      {inventory.state === 'reported'
                        ? `Version ${inventory.version}`
                        : inventory.state === 'absent'
                          ? 'App absent from this report'
                          : 'Unknown'}
                      ,{' '}
                      <Timestamp
                        value={{ kind: 'rfc3339', value: inventory.observedAt }}
                      />
                    </>
                  )
                },
              },
              {
                key: 'appReporting',
                header: 'Reported by the Mac',
                render: (row: CatalogueTargetStatus) => {
                  const evidence = row.appReporting
                  if (evidence?.result !== 'observed') return 'Unknown'
                  const source =
                    evidence.kind === 'pending-app'
                      ? 'App process'
                      : 'Patcher progress'
                  return (
                    <>
                      {source}:{' '}
                      {evidence.fact === 'not-running'
                        ? 'not running'
                        : evidence.fact}
                      ,{' '}
                      <Timestamp
                        value={{ kind: 'rfc3339', value: evidence.observedAt }}
                      />
                    </>
                  )
                },
              },
              ...(status.value.targets.some((row) => row.scripts !== undefined)
                ? [
                    {
                      key: 'scripts' as const,
                      header: 'Scripts',
                      render: (row: CatalogueTargetStatus) => (
                        <ScriptStepsCell
                          steps={row.scripts ?? []}
                          enrolmentId={row.enrolmentId}
                          canRetry={canRetryMac && deliveryAvailable}
                          busy={busy}
                          onRetry={(step) => retryScript(step.id)}
                          readOutput={
                            canReadScriptOutput
                              ? (step) => api.readScriptOutput(itemId, step.id)
                              : undefined
                          }
                        />
                      ),
                    },
                  ]
                : []),
              {
                key: 'latestAttempt',
                header: 'Latest delivery',
                render: (row: CatalogueTargetStatus) => {
                  const attempt = row.latestAttempt
                  if (attempt === null) return 'No delivery attempt recorded'
                  return (
                    <>
                      {latestDeliveryText(attempt)} Queued{' '}
                      <Timestamp
                        value={{ kind: 'rfc3339', value: attempt.queuedAt }}
                      />{' '}
                      <Link
                        to={packageDeliveryHref(
                          row.enrolmentId,
                          attempt.delivery.id,
                          returnContext,
                        )}
                      >
                        View this delivery on the Mac
                      </Link>
                      {attempt.dispatchedAt === undefined ? null : (
                        <div>
                          Last sent:{' '}
                          <Timestamp
                            value={{
                              kind: 'rfc3339',
                              value: attempt.dispatchedAt,
                            }}
                          />
                          {attempt.dispatchReason === 'deadline-reached'
                            ? ' (update deadline reached)'
                            : attempt.dispatchReason === 'app-not-running'
                              ? ' (app reported closed)'
                              : ''}
                        </div>
                      )}
                      {attempt.delivery.acknowledgement.at === null ? null : (
                        <div>
                          Mac answer:{' '}
                          <Timestamp
                            value={{
                              kind: 'rfc3339',
                              value: attempt.delivery.acknowledgement.at,
                            }}
                          />
                        </div>
                      )}
                      {canRetryMac &&
                      deliveryAvailable &&
                      row.retryable &&
                      !retiredRevision(attempt.revisionId) ? (
                        <Button
                          variant="secondary"
                          disabled={busy}
                          onClick={() => retryDelivery(attempt.delivery.id)}
                        >
                          Retry delivery
                          <span className="sr-only">
                            {' '}
                            for enrolment {row.enrolmentId}
                          </span>
                        </Button>
                      ) : null}
                    </>
                  )
                },
              },
            ]}
          />
          {status.value.nextAfter !== null ? (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => void showMore()}
            >
              Show more assigned Macs
            </Button>
          ) : null}
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => void load()}
          >
            Refresh assignments
          </Button>
        </>
      )}
      {withdrawing === null ? null : (
        <ConfirmWithBlastRadius
          open
          title={`Withdraw ${itemName}?`}
          actionLabel="Withdraw assignment"
          object={{ kind: 'Assignment', name: targetName(withdrawing) }}
          blastRadius={
            withdrawing.targetKind === 'group'
              ? 'Every Mac this group reaches.'
              : 'This Mac only.'
          }
          impact={{
            kind: 'fleet-change',
            description:
              'No new delivery is queued for this assignment. Nothing is uninstalled, and a delivery already queued is not recalled.',
          }}
          busy={busy}
          onCancel={() => setWithdrawing(null)}
          onConfirm={() =>
            void act(async () => {
              await api.withdraw(itemId, withdrawing.id)
              return 'Assignment withdrawn. Nothing is uninstalled, and a delivery already queued is not recalled.'
            }).then(() => setWithdrawing(null))
          }
        />
      )}
    </section>
  )
}
