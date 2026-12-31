import type { ReactNode } from 'react'
import { catalogueStatus } from '../fleet/device-beta-policy'
import { Link, useLocation, useSearchParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ListPage,
  Panel,
  Table,
  Timestamp,
} from '../../components'
import { DocumentationLink } from '../../components/documentation-link'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import { UnsavedQuery } from '../../components/unsaved-changes'
import { useFragmentScroll } from '../../lib/use-fragment-scroll'
import {
  connectorStateLabels,
  connectorStateTones,
  useConnectorStatus,
  type ConnectorReads,
  type ConnectorRow,
} from './connector-status'
import {
  SettingsFinder,
  settingsDirectoryPath,
  useSettingsReturn,
} from '../settings-directory/SettingsFinder'
import { appleBusinessSetupSectionId } from '../settings-directory/settings-directory'
import { AppleBusinessSetup } from './AppleBusinessSetup'
import { setupConnectorAnchor } from './SetupReturnLink'

const purpose = {
  'push-certificate': 'Required for Apple MDM',
  'identity-provider': 'Required for console sign-in',
  'ade-token': 'For Automated Device Enrolment only',
  'service-certificates': 'Optional',
  'enrolment-issuer': 'Required for device enrolment',
  'notification-sink': 'Optional',
  'apps-token': 'Optional',
} as const satisfies Record<ConnectorRow['id'], string>

function requiredConnector(id: ConnectorRow['id']) {
  return purpose[id].startsWith('Required')
}

const setupGuides = {
  'push-certificate': connectorGuideHrefs.pushCertificate,
  'identity-provider': connectorGuideHrefs.identityProvider,
  'ade-token': connectorGuideHrefs.adeSetup,
  'service-certificates': connectorGuideHrefs.serviceCertificates,
  'enrolment-issuer': connectorGuideHrefs.enrolmentIssuer,
  'notification-sink': connectorGuideHrefs.notificationSink,
  'apps-token': connectorGuideHrefs.appsAndBooks,
} as const satisfies Record<ConnectorRow['id'], string>

export function ConnectorStatusTable({
  rows,
  pushAction,
}: {
  readonly rows: readonly ConnectorRow[]
  readonly pushAction?: ReactNode
}) {
  const [parameters] = useSearchParams()
  return (
    <Table
      caption="Connector status"
      rowKey={(row) => row.id}
      rows={[...rows].sort(
        (left, right) =>
          Number(requiredConnector(right.id)) -
          Number(requiredConnector(left.id)),
      )}
      stickyHeader
      layout="cards"
      columns={[
        {
          key: 'name',
          header: 'Connector',
          primary: true,
          render: (row) => (
            <div className="flex min-w-0 flex-col gap-1">
              <strong id={setupConnectorAnchor(row.id)}>{row.name}</strong>
              <span className="text-ink-muted">{purpose[row.id]}</span>
              <span className="text-ink-soft">{row.detail}</span>
              {row.adeSync === undefined ? null : row.adeSync.status ===
                'unavailable' ? (
                <span className="text-ink-muted">
                  Local sync status could not be read.
                </span>
              ) : (
                <span className="text-ink-muted">
                  Local sync: {row.adeSync.status}. Last successful sync:{' '}
                  {row.adeSync.completedAt === null ? (
                    'None recorded'
                  ) : (
                    <Timestamp
                      value={{
                        kind: 'rfc3339',
                        value: row.adeSync.completedAt,
                      }}
                    />
                  )}
                </span>
              )}
              {row.evidence === undefined ? null : (
                <span className="text-ink-muted">
                  {row.evidence.source}:{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: row.evidence.at }}
                  />
                </span>
              )}
            </div>
          ),
        },
        {
          key: 'state',
          header: 'Status',
          render: (row) => (
            <span data-connector-state={row.state}>
              <Badge tone={connectorStateTones[row.state]}>
                {row.expiryState === 'expiring'
                  ? 'Expiring'
                  : row.expiryState === 'expired'
                    ? 'Expired'
                    : connectorStateLabels[row.state]}
              </Badge>
            </span>
          ),
        },
        {
          key: 'expiresAt',
          header: 'Expiry',
          render: (row) =>
            row.expiresAt === null ? (
              <span className="text-ink-muted">None recorded</span>
            ) : (
              <Timestamp value={{ kind: 'rfc3339', value: row.expiresAt }} />
            ),
        },
        {
          key: 'action',
          header: 'Action',
          render: (row) => {
            const links = [row.action, row.related ?? null].flatMap((link) =>
              link === null ? [] : [link],
            )
            const localAction =
              row.id === 'push-certificate' ? pushAction : null
            const guide =
              row.id === 'ade-token' && row.recovery !== undefined
                ? row.recovery
                : { label: 'Read setup guide', href: setupGuides[row.id] }
            return (
              <div className="flex flex-wrap gap-3">
                {localAction}
                {links.map((link) => (
                  <Link
                    key={link.href}
                    to={link.href}
                    state={{
                      setupReturn: {
                        query: parameters.get('q') ?? '',
                        anchor: setupConnectorAnchor(row.id),
                      },
                    }}
                  >
                    {link.label}
                  </Link>
                ))}
                <DocumentationLink href={guide.href}>
                  {guide.label}
                </DocumentationLink>
                {row.recovery !== undefined && row.recovery !== guide && (
                  <DocumentationLink href={row.recovery.href}>
                    {row.recovery.label}
                  </DocumentationLink>
                )}
              </div>
            )
          },
        },
      ]}
    />
  )
}

/** The way to the organisation's name and employee support contact. */
export function OrganisationLink() {
  const { hasCapability } = useCapabilities()
  if (!hasCapability('governance.read')) return null
  return (
    <Panel>
      <p>
        Set the organisation name and help desk contact employees see.{' '}
        <Link className="ui-inline-link" to="/settings/organisation">
          Open organisation
        </Link>
      </p>
    </Panel>
  )
}

function AppleBetaProgrammes({
  read,
}: {
  readonly read: ConnectorReads['adeToken']
}) {
  const { administrativeAuthority, appleMDMDisabled } = useCapabilities()
  if (!administrativeAuthority || appleMDMDisabled) return null
  const catalogue = read.kind === 'ready' ? read.value.betaCatalogue : undefined
  return (
    <section aria-label="Apple beta programmes">
      <Panel>
        <h2>Apple beta programmes</h2>
        <p>
          Recorded from the current Automated Device Enrolment connection. This
          list does not enrol devices or install software.
        </p>
        <p>
          Set a device&apos;s beta policy on its record, under{' '}
          <Link className="ui-inline-link" to="/devices">
            All devices
          </Link>{' '}
          or, before it enrols,{' '}
          <Link className="ui-inline-link" to="/devices/enrolment/automated">
            Automated enrolment
          </Link>
          .
        </p>
        <p role="status">
          {read.kind === 'loading'
            ? 'Reading programme status…'
            : catalogueStatus[catalogue?.status ?? 'unavailable']}
        </p>
        {catalogue?.observedAt != null && (
          <p>
            Last confirmed by Apple:{' '}
            <Timestamp
              value={{ kind: 'rfc3339', value: catalogue.observedAt }}
            />
          </p>
        )}
        {catalogue?.status === 'unavailable' &&
          catalogue.lastAttemptAt !== null && (
            <p>
              Last lookup failed:{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: catalogue.lastAttemptAt }}
              />
              {catalogue.programmes.length > 0
                ? ' Showing the last confirmed list.'
                : null}
            </p>
          )}
        {catalogue !== undefined && catalogue.programmes.length > 0 && (
          <Table
            caption="Recorded Apple beta programmes"
            rowKey={({ os, title }) => JSON.stringify([os, title])}
            rows={catalogue.programmes}
            layout="cards"
            columns={[
              {
                key: 'title',
                header: 'Programme',
                primary: true,
                render: ({ title }) => title,
              },
              { key: 'os', header: 'OS', render: ({ os }) => os },
            ]}
          />
        )}
      </Panel>
    </section>
  )
}

function RequiredSetup({ rows }: { readonly rows: readonly ConnectorRow[] }) {
  const required = rows.filter(({ id }) => requiredConnector(id))
  if (required.length === 0) return null
  return (
    <Panel>
      <section aria-labelledby="required-setup">
        <h2 id="required-setup" className="ui-panel__title">
          Setup checklist
        </h2>
        <ul className="settings-setup-checklist">
          {required.map(({ id, name, state, expiryState }) => (
            <li key={id}>
              <Link to={`#${setupConnectorAnchor(id)}`} preventScrollReset>
                {name}
              </Link>
              <Badge tone={connectorStateTones[state]}>
                {expiryState === 'expired'
                  ? 'Expired'
                  : expiryState === 'expiring'
                    ? 'Expiring'
                    : connectorStateLabels[state]}
              </Badge>
            </li>
          ))}
        </ul>
      </section>
    </Panel>
  )
}

const setupFocus = (_parameters: URLSearchParams, hash?: string) =>
  hash === '#' + appleBusinessSetupSectionId ? 'apple-business' : 'checklist'

/** Commissioning checklist and independent connector status. */
export function SettingsSetupPage() {
  const { rows, loading, retryPush, adeToken } = useConnectorStatus('setup')
  const { hash, search } = useLocation()
  const withView = (view: string) => {
    const parameters = new URLSearchParams(search)
    parameters.set('view', view)
    return `/settings?${parameters}`
  }
  const { hasCapability } = useCapabilities()
  const settingsReturn = useSettingsReturn()
  const appleBusiness = hash === `#${appleBusinessSetupSectionId}`
  useFragmentScroll({
    enabled: appleBusiness || hash.startsWith('#connector-'),
    pending: loading,
  })
  return (
    <ListPage
      eyebrow="Settings"
      about={
        <p>
          Required steps depend on the services you use. Check the last
          successful read before renewing a connection. Optional services can
          stay unconfigured.
        </p>
      }
      title={appleBusiness ? 'Apple Business' : 'Setup'}
      description={
        appleBusiness
          ? undefined
          : 'Check the connections required to get started and the optional services you use.'
      }
      toolbarActions={
        appleBusiness ? (
          <Link
            className="ui-inline-link"
            to={
              settingsReturn === settingsDirectoryPath
                ? withView('checklist')
                : settingsReturn
            }
          >
            {settingsReturn === settingsDirectoryPath
              ? 'Back to Setup'
              : 'Back to settings results'}
          </Link>
        ) : undefined
      }
      filters={appleBusiness ? undefined : <SettingsFinder />}
    >
      {appleBusiness ? (
        <UnsavedQuery.Provider value={setupFocus}>
          <AppleBusinessSetup />
          <AppleBetaProgrammes read={adeToken} />
        </UnsavedQuery.Provider>
      ) : (
        <>
          <RequiredSetup rows={rows} />
          <Panel>
            <ConnectorStatusTable
              rows={rows}
              pushAction={
                retryPush === undefined ? null : (
                  <Button variant="secondary" onClick={retryPush}>
                    Retry status read
                  </Button>
                )
              }
            />
          </Panel>
          {hasCapability('governance.read') ? (
            <nav className="settings-setup-related" aria-label="More setup">
              <Link
                to={`${withView('apple-business')}#${appleBusinessSetupSectionId}`}
              >
                Apple Business connection
              </Link>
              <Link to="/settings/organisation">
                Organisation name and help desk
              </Link>
            </nav>
          ) : null}
        </>
      )}
    </ListPage>
  )
}
