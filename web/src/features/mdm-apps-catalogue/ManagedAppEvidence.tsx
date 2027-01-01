import { NativeSelect } from '@m7kni/ui'
import { Link, useLocation, useNavigate } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  createOwnerApiClient,
  type MDMFleetEnrolmentDetail,
  type MDMTypedRecord,
} from '../../admin-api'
import {
  FactList,
  Field,
  IdentifierCopy,
  QueryBoundary,
  Timestamp,
} from '../../components'
import { consoleHref } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  appBlockHref,
  blockableBundleId,
  canDraftAppBlock,
} from '../mdm-configuration/app-block'
import {
  listMDMDeclarations,
  type MDMDeclarationAssignment,
} from '../mdm-declarations/mdm-declarations-api'
import type { CatalogueIOSApp } from './apps-catalogue-api'

export function appConfigurationHref(app: CatalogueIOSApp): string {
  return consoleHref('mdm-configuration-detail', {
    family: 'declaration',
    configurationId: app.id,
  })
}

/** A report can identify a declaration on one enrolment, not its revision. */
export function managedAppObservation(
  detail: Pick<
    MDMFleetEnrolmentDetail,
    'enrolment' | 'declarativeStatus' | 'deviceFacts'
  >,
  declarationIdentifier: string,
  enrolmentId: string,
): {
  state: 'unavailable' | 'unreported' | 'invalid' | 'partial' | 'reported'
  observedAt: string | null
  records: readonly MDMTypedRecord[]
} {
  if (
    detail.enrolment.enrolmentId !== enrolmentId ||
    detail.enrolment.platform !== 'ios' ||
    detail.declarativeStatus === 'unavailable'
  )
    return { state: 'unavailable', observedAt: null, records: [] }
  const fact = detail.deviceFacts.items.find(
    (item) => item.statusItem === 'app.managed.list' && item.kind === 'apps',
  )
  const records: readonly MDMTypedRecord[] =
    fact !== undefined &&
    (fact.state === 'reported' || fact.state === 'partial') &&
    Array.isArray(fact.value)
      ? fact.value
      : []
  return {
    state: fact?.state ?? 'unreported',
    observedAt: fact?.observedAt ?? null,
    records: records.filter(
      (record) => record['declaration-identifier'] === declarationIdentifier,
    ),
  }
}

function EnrolmentObservation({
  enrolmentId,
  identifier,
  channel,
}: {
  readonly enrolmentId: string
  readonly identifier: string
  readonly channel: MDMDeclarationAssignment['channel']
}) {
  const { hasCapability } = useCapabilities()
  const query = useConsoleQuery({
    key: enrolmentId,
    load: () => createOwnerApiClient().getMDMEnrolment(enrolmentId),
    poll: (options) =>
      createOwnerApiClient().getMDMEnrolment(enrolmentId, options),
  })
  return (
    <QueryBoundary
      state={query.state}
      subject="managed app report"
      capability="fleet.read"
      onRetry={query.reload}
      empty={{ when: () => false, view: null }}
    >
      {(detail) => {
        const report = managedAppObservation(detail, identifier, enrolmentId)
        if (report.state === 'unavailable')
          return <p>Managed app evidence is unavailable for this enrolment.</p>
        const { modelFamily, osVersion, serialNumber } = detail.enrolment
        return (
          <>
            {query.lastRead && (
              <p>
                Last read{' '}
                <Timestamp
                  value={{
                    kind: 'rfc3339',
                    value: query.lastRead.toISOString(),
                  }}
                />
                .
              </p>
            )}
            <p>
              Enrolment device:{' '}
              {[
                detail.intendedDeviceName,
                modelFamily,
                osVersion === null ? null : `OS ${osVersion}`,
                serialNumber === null ? null : `serial ${serialNumber}`,
              ]
                .filter((part) => part !== undefined && part !== null)
                .join(' · ') || 'no device details reported'}
            </p>
            <p>
              Source: MDM managed app list (<code>app.managed.list</code>) ·{' '}
              {channel === 'device' ? 'Device channel' : 'User channel'}
              {report.observedAt === null ? null : (
                <>
                  {' · '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: report.observedAt }}
                  />
                </>
              )}
            </p>
            {report.state === 'invalid' ? (
              <p>The managed app report could not be read.</p>
            ) : report.state === 'unreported' ? (
              <p>No managed app list has been reported.</p>
            ) : (
              <>
                {report.state === 'partial' ? (
                  <p>The managed app report is partial.</p>
                ) : null}
                {report.records.length === 0 ? (
                  <p>
                    No row in this report names this declaration. Installation
                    is unknown; installed app inventory is separate.
                  </p>
                ) : (
                  <ul>
                    {report.records.map((record) => (
                      <li key={record.identifier}>
                        Reported bundle <code>{record.identifier}</code>:{' '}
                        {record.state ?? 'State not reported'}. Observed version{' '}
                        {record['short-version'] ?? 'not reported'}
                        {record.version === undefined
                          ? ''
                          : ` (build ${record.version})`}
                        {record['external-version-id'] === undefined
                          ? ''
                          : `, external version ID ${record['external-version-id']}`}
                        {record['update-state'] === undefined
                          ? ''
                          : `. Update state: ${record['update-state']}`}
                        {' · '}
                        <Timestamp
                          value={{ kind: 'rfc3339', value: record.observedAt }}
                        />
                        {query.state.status === 'ready' &&
                        !query.state.refreshing &&
                        report.state === 'reported' &&
                        !detail.personallyOwned &&
                        canDraftAppBlock(hasCapability) &&
                        blockableBundleId(record.identifier) ? (
                          <>
                            {' '}
                            ·{' '}
                            <Link
                              to={appBlockHref(record.identifier, enrolmentId)}
                            >
                              Block app
                            </Link>
                          </>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                )}
              </>
            )}
          </>
        )
      }}
    </QueryBoundary>
  )
}

export function ManagedAppEvidence({ app }: { readonly app: CatalogueIOSApp }) {
  const { pathname, search, hash, state } = useLocation()
  const navigate = useNavigate()
  const selected = new URLSearchParams(search).get('appTarget') ?? ''
  const context = { returnTo: `${pathname}${search}${hash}` }
  const query = useConsoleQuery({
    key: 'managed-app-targets',
    load: listMDMDeclarations,
  })
  return (
    <>
      <p>
        <Link to={appConfigurationHref(app)}>
          View configuration and targets
        </Link>
        . Licence counts are not delivery or installation results.
      </p>
      <p>
        Reports are grouped by declaration identifier{' '}
        <code>{app.identifier}</code>. That identifier stays the same when the
        configured app changes.
      </p>
      <QueryBoundary
        state={query.state}
        subject="declaration targets"
        capability="fleet.read"
        onRetry={query.reload}
        empty={{ when: () => false, view: null }}
      >
        {(read) => {
          const declaration = read.items.find(
            (item) =>
              item.id === app.id &&
              item.identifier === app.identifier &&
              item.type === 'com.apple.configuration.app.managed',
          )
          if (declaration === undefined)
            return (
              <p>
                This declaration is not in the returned list. Its targets are
                unknown.
              </p>
            )
          const targets = declaration.assignments
          const latest = targets.reduce<string | null>(
            (current, assignment) => {
              const observed = assignment.reported?.observedAt ?? null
              return observed !== null &&
                (current === null || Date.parse(observed) > Date.parse(current))
                ? observed
                : current
            },
            null,
          )
          const target = targets.find(
            ({ enrolmentId }) => enrolmentId === selected,
          )
          return (
            <>
              <FactList
                label="Managed app declaration"
                items={[
                  {
                    label: 'Configured revision',
                    value:
                      declaration.revisionId === null ? (
                        'Unavailable'
                      ) : (
                        <IdentifierCopy
                          value={declaration.revisionId}
                          label="revision ID"
                        />
                      ),
                  },
                  { label: 'Assignments in this read', value: targets.length },
                  {
                    label: 'Latest declaration report in this read',
                    value:
                      latest === null ? (
                        'No report in the loaded targets'
                      ) : (
                        <Timestamp value={{ kind: 'rfc3339', value: latest }} />
                      ),
                  },
                ]}
              />
              {declaration.assignmentsStatus === 'partial' ? (
                <p>Only some targets are listed.</p>
              ) : null}
              {targets.length === 0 ? (
                <p>No targets are currently listed for this declaration.</p>
              ) : (
                <Field
                  id="managed-app-target"
                  label="Read an assigned enrolment's report"
                >
                  <NativeSelect
                    value={target?.enrolmentId ?? ''}
                    onChange={(event) => {
                      const next = new URLSearchParams(search)
                      if (event.target.value === '') next.delete('appTarget')
                      else next.set('appTarget', event.target.value)
                      void navigate(
                        { pathname, search: `?${next}`, hash },
                        { replace: true, preventScrollReset: true, state },
                      )
                    }}
                  >
                    <option value="">Choose an enrolment</option>
                    {targets.map(({ enrolmentId, channel }) => (
                      <option key={enrolmentId} value={enrolmentId}>
                        {enrolmentId} ({channel} channel)
                      </option>
                    ))}
                  </NativeSelect>
                </Field>
              )}
              {target === undefined ? null : (
                <>
                  <p>
                    The retained report on this enrolment may describe an
                    earlier app. It is not evidence of delivery for the current
                    app.
                  </p>
                  <p>
                    <strong>Intended version: unavailable.</strong> The report
                    does not link the observed bundle on this enrolment to an
                    exact declaration revision and its version pin.
                  </p>
                  <EnrolmentObservation
                    enrolmentId={target.enrolmentId}
                    identifier={app.identifier}
                    channel={target.channel}
                  />
                  <p>
                    <Link
                      to={deviceRecordHref(
                        'enrolment',
                        target.enrolmentId,
                        'inventory',
                        context,
                      )}
                    >
                      View managed app facts on this enrolment
                    </Link>
                    {' · '}
                    <Link
                      to={deviceRecordHref(
                        'enrolment',
                        target.enrolmentId,
                        'software',
                        context,
                      )}
                    >
                      View installed inventory on this enrolment
                    </Link>
                  </p>
                </>
              )}
            </>
          )
        }}
      </QueryBoundary>
    </>
  )
}
