import { IdentifierMenu } from '../../components/identifier-menu'
import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react'
import { Link, useLocation } from 'react-router'
import { createOwnerApiClient } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DataErrorState,
  DataLoadingState,
  Field,
  Table,
  Timestamp,
} from '../../components'
import { consoleHref } from '../../lib/console-links'
import { AccessMessage } from '../access/access-presentation'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { useGroupDirectory } from '../library-assignments/use-group-directory'
import type { CatalogueRevision } from './package-catalogue-api'
import {
  isSystemViewEnrolmentId,
  type SelfServiceAPI,
  type SelfServiceOffer,
  type SelfServicePage,
  type SystemViewOfferEvidence,
  type SystemViewReadiness,
} from './self-service-api'
import { selfServiceFailure } from './self-service-presentation'

// An Owner's self-service offers of one catalogue item (issue 1573). An offer
// installs nothing: a Mac in the group lists the item and may ask for it.
export function SelfServiceOffersSection({
  itemId,
  itemName,
  revisions,
  canOffer,
  itemRetired = false,
  waitingForPromotion = false,
  refreshes = 0,
  api: given,
}: {
  readonly itemId: string
  readonly itemName: string
  readonly revisions: readonly CatalogueRevision[]
  readonly canOffer: boolean
  readonly itemRetired?: boolean
  readonly waitingForPromotion?: boolean
  readonly refreshes?: number
  readonly api?: SelfServiceAPI
}) {
  const formId = useId()
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  const api = useMemo(
    () => given ?? createOwnerApiClient().selfService,
    [given],
  )
  const directory = useGroupDirectory()
  const groups = directory.kind === 'loaded' ? directory.directory.groups : []
  const groupName = new Map(groups.map((group) => [group.id, group.name]))
  const [offers, setOffers] = useState<
    SelfServicePage<SelfServiceOffer> | 'loading' | 'failed'
  >('loading')
  const [groupId, setGroupId] = useState('')
  // '' follows the promoted revision; an approved revision ID pins that one.
  const [revisionId, setRevisionId] = useState('')
  const [needsApproval, setNeedsApproval] = useState(true)
  const [systemViewEnrolmentId, setSystemViewEnrolmentId] = useState('')
  const target = systemViewEnrolmentId.trim()
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{
    readonly text: string
    readonly failed: boolean
  } | null>(null)
  const active = useRef(true)
  const latestRead = useRef(0)
  const load = useCallback(async () => {
    if (!active.current) return
    const read = ++latestRead.current
    try {
      const value = await api.readOffers(itemId)
      if (read === latestRead.current) setOffers(value)
    } catch {
      if (read === latestRead.current) setOffers('failed')
    }
  }, [api, itemId])
  useEffect(() => {
    active.current = true
    void Promise.resolve().then(() => load())
    return () => {
      active.current = false
      latestRead.current += 1
    }
  }, [load, refreshes])
  const revisionById = new Map(revisions.map((row) => [row.id, row]))
  const approved = revisions.filter(
    (revision) => revision.approval !== null && revision.retiredAt === null,
  )
  const disabledOffer = (row: SelfServiceOffer) =>
    itemRetired ||
    (row.revisionId !== null &&
      revisionById.get(row.revisionId)?.retiredAt != null)
  const fixedSelection = approved.some((row) => row.id === revisionId)
  const unavailableSelection = revisionId !== '' && !fixedSelection
  const act = async (work: () => Promise<string>) => {
    if (busy) return
    setBusy(true)
    try {
      setMessage({ text: await work(), failed: false })
    } catch (error) {
      setMessage({ text: selfServiceFailure(error), failed: true })
    } finally {
      setBusy(false)
      void load()
    }
  }
  const offer = (refreshSystemView = false) => {
    if (!canOffer || itemRetired || unavailableSelection) return
    if (groupId === '') {
      setMessage({ text: 'Choose the device group.', failed: true })
      return
    }
    if (!needsApproval && revisionId === '') {
      setMessage({
        text: 'An offer without approval must pin one approved revision.',
        failed: true,
      })
      return
    }
    const systemView =
      !needsApproval && revisionId !== '' ? systemViewEnrolmentId.trim() : ''
    void act(async () => {
      await api.offer(itemId, {
        groupId,
        approval: needsApproval ? 'required' : 'not-required',
        ...(systemView === '' ? {} : { systemViewEnrolmentId: systemView }),
        ...(refreshSystemView ? { refreshSystemView: true } : {}),
        ...(revisionId === ''
          ? { versionPolicy: 'follow-approved' as const }
          : { versionPolicy: 'fixed' as const, revisionId }),
      })
      if (refreshSystemView)
        return 'Refresh queued. Try the install again after the Mac syncs its declarations.'
      return systemView === ''
        ? `${itemName} is offered in self-service. Nothing installs until a Mac asks.`
        : `The System View offer for ${itemName} is recorded for the selected Mac. A compatible management app and user action are still needed.`
    })
  }
  return (
    <section aria-label={`Self-service offers of ${itemName}`}>
      <h3 id="signed-package-self-service">Self-service</h3>
      {!deviceGroupScoped && hasCapability('fleet.read') ? (
        <p>
          <Link to={consoleHref('requests', undefined, { view: 'tools' })}>
            View managed app requests
          </Link>
        </p>
      ) : null}
      {offers === 'loading' ? (
        <DataLoadingState label="Loading self-service offers" rows={2} />
      ) : offers === 'failed' ? (
        <DataErrorState
          subject="The self-service offers"
          unchanged="Nothing is shown until they load."
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Retry the offers
            </Button>
          }
        />
      ) : (
        <Table
          caption={`Self-service offers of ${itemName}`}
          rows={offers.items}
          rowKey={(row) => row.id}
          empty="Not offered to any group."
          columns={[
            {
              key: 'groupId',
              header: 'Group',
              render: (row: SelfServiceOffer) => (
                <>
                  {groupName.get(row.groupId) ?? (
                    <span className="ui-machine-value">{row.groupId}</span>
                  )}
                  <IdentifierMenu
                    subject="Group"
                    ids={[{ label: 'group ID', value: row.groupId }]}
                  />
                </>
              ),
            },
            {
              key: 'versionPolicy',
              header: 'Version',
              render: (row: SelfServiceOffer) =>
                row.revisionId === null
                  ? 'Follows the promoted revision'
                  : `Fixed to revision ${revisionById.get(row.revisionId)?.number ?? row.revisionId}`,
            },
            {
              key: 'systemView',
              header: 'Recorded route',
              render: (row: SelfServiceOffer) =>
                row.systemView === undefined ? (
                  'BrewMDM Self Service'
                ) : (
                  <SystemViewOfferReadback
                    evidence={row.systemView}
                    withdrawn={row.withdrawnAt !== null}
                    retired={disabledOffer(row)}
                  />
                ),
            },
            {
              key: 'approval',
              header: 'Approval',
              render: (row: SelfServiceOffer) =>
                row.approval === 'required' ? 'Required' : 'Not required',
            },
            {
              key: 'id',
              header: 'State',
              render: (row: SelfServiceOffer) =>
                row.withdrawnAt !== null ? (
                  <>
                    Withdrawn{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: row.withdrawnAt }}
                    />
                  </>
                ) : (
                  <>
                    {disabledOffer(row) ? (
                      <Badge tone="neutral">Disabled by retirement</Badge>
                    ) : row.revisionId === null && waitingForPromotion ? (
                      <Badge tone="neutral">Waiting for promotion</Badge>
                    ) : !canOffer ? (
                      'Live'
                    ) : null}
                    {canOffer && (
                      <Button
                        variant="secondary"
                        size="sm"
                        disabled={busy}
                        onClick={() =>
                          void act(async () => {
                            await api.withdraw(itemId, row.id)
                            return 'The offer is withdrawn. This does not uninstall software or recall deliveries already queued.'
                          })
                        }
                      >
                        Withdraw offer
                      </Button>
                    )}
                  </>
                ),
            },
          ]}
        />
      )}
      {canOffer && !itemRetired ? (
        <form
          onSubmit={(event) => {
            event.preventDefault()
            offer()
          }}
        >
          <Field id={`${formId}-group`} label="Device group">
            <NativeSelect
              value={groupId}
              onChange={(event) => setGroupId(event.target.value)}
            >
              <option value="">Choose a group</option>
              {groups.map((group) => (
                <option key={group.id} value={group.id}>
                  {group.name}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field id={`${formId}-revision`} label="Version offered">
            <NativeSelect
              value={unavailableSelection ? 'unavailable' : revisionId}
              onChange={(event) => setRevisionId(event.target.value)}
            >
              {unavailableSelection && (
                <option value="unavailable" disabled>
                  Choose an eligible revision or follow the promoted revision
                </option>
              )}
              <option value="">Follow the promoted revision</option>
              {approved.map((revision) => (
                <option key={revision.id} value={revision.id}>
                  Revision {revision.number} ({revision.targetVersion})
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field id={`${formId}-approval`} label="Approval">
            <NativeSelect
              value={needsApproval ? 'required' : 'not-required'}
              onChange={(event) =>
                setNeedsApproval(event.target.value === 'required')
              }
            >
              <option value="required">
                An Owner, Admin or Operator approves each request
              </option>
              <option value="not-required">
                Install when a Mac asks (pinned revision only)
              </option>
            </NativeSelect>
          </Field>
          {!needsApproval && fixedSelection ? (
            <>
              <Field
                id={`${formId}-system-view`}
                label="Mac enrolment ID for system install view (optional)"
                hint="Use the enrolment ID of one supervised Mac in the group with declarative management enabled and a compatible management app installed. Leave blank for companion self-service only. To refresh an expired install, select the original group, revision and Mac."
              >
                <input
                  value={systemViewEnrolmentId}
                  onChange={(event) =>
                    setSystemViewEnrolmentId(event.target.value)
                  }
                  pattern="[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
                />
              </Field>
              {isSystemViewEnrolmentId(target) ? (
                <SystemViewReadinessStatus
                  key={`${itemId}:${target}`}
                  api={api}
                  itemId={itemId}
                  enrolmentId={target}
                />
              ) : null}
            </>
          ) : null}
          <Button type="submit" disabled={busy || unavailableSelection}>
            Offer in self-service
          </Button>
          {!needsApproval &&
          fixedSelection &&
          systemViewEnrolmentId.trim() !== '' ? (
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => offer(true)}
            >
              Refresh system install offer
            </Button>
          ) : null}
        </form>
      ) : null}
      {message === null ? null : (
        <AccessMessage failed={message.failed}>{message.text}</AccessMessage>
      )}
    </section>
  )
}

const systemViewEligibilityText: Record<
  SystemViewReadiness['targetEligibility'],
  string
> = {
  eligible: 'This Mac meets the System View device requirements.',
  'unsupported-target': 'This enrolment does not support System View packages.',
  'supervision-unconfirmed': 'Supervision is not confirmed for this Mac.',
  'system-view-unsupported':
    'The Mac’s macOS version does not support the System View.',
  'declaration-unavailable':
    'The declarative management capability needed for System View is unavailable for this Mac.',
}

function SystemViewOfferReadback({
  evidence,
  withdrawn,
  retired,
}: {
  readonly evidence: SystemViewOfferEvidence
  readonly withdrawn: boolean
  readonly retired: boolean
}) {
  const { pathname, search } = useLocation()
  return (
    <>
      <div>Apple System View</div>
      {evidence.enrolmentId === null ? null : (
        <Link
          to={deviceRecordHref('enrolment', evidence.enrolmentId, 'software', {
            returnTo: `${pathname}${search}`,
          })}
        >
          Selected Mac
        </Link>
      )}
      {withdrawn ? null : !retired && evidence.available ? (
        <>
          <div>
            {evidence.packageObservedAt === null ? (
              'No package status reported'
            ) : (
              <>
                Package status: {evidence.packageState},{' '}
                <Timestamp
                  value={{ kind: 'rfc3339', value: evidence.packageObservedAt }}
                />
              </>
            )}
          </div>
          <div>
            {evidence.appObservedAt === null ? (
              'No fresh matching app inventory after the package receipt'
            ) : (
              <>
                App version {evidence.observedAppVersion} in MDM inventory,{' '}
                <Timestamp
                  value={{ kind: 'rfc3339', value: evidence.appObservedAt }}
                />
              </>
            )}
          </div>
        </>
      ) : (
        <div>Publication not currently available</div>
      )}
    </>
  )
}

const systemViewAppText: Record<SystemViewReadiness['managementApp'], string> =
  {
    'not-configured':
      'No management app is named in Settings. Apple shows System View items only inside a management app.',
    'not-reported':
      'The management app named in Settings is not in this Mac’s current managed app report.',
    installed:
      'The management app named in Settings is installed and managed on this Mac.',
  }

function SystemViewReadinessStatus({
  api,
  itemId,
  enrolmentId,
}: {
  readonly api: SelfServiceAPI
  readonly itemId: string
  readonly enrolmentId: string
}) {
  const [readiness, setReadiness] = useState<
    SystemViewReadiness | 'checking' | 'unavailable'
  >('checking')
  useEffect(() => {
    const controller = new AbortController()
    void api
      .readSystemViewReadiness(itemId, enrolmentId, controller.signal)
      .then(
        (value) => {
          if (!controller.signal.aborted) setReadiness(value)
        },
        () => {
          if (!controller.signal.aborted) setReadiness('unavailable')
        },
      )
    return () => controller.abort()
  }, [api, itemId, enrolmentId])

  return (
    <p role="status">
      {readiness === 'checking'
        ? 'Checking System View readiness.'
        : readiness === 'unavailable'
          ? 'System View readiness is unavailable for this enrolment.'
          : `${systemViewEligibilityText[readiness.targetEligibility]} ${systemViewAppText[readiness.managementApp]}`}
    </p>
  )
}
