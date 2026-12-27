import { useEffect, type ReactNode } from 'react'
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
import { useFragmentScroll } from '../../lib/use-fragment-scroll'
import {
  connectorStateLabels,
  connectorStateTones,
  useConnectorStatus,
  type ConnectorReads,
  type ConnectorRow,
} from './connector-status'
import { SettingsFinder } from '../settings-directory/SettingsFinder'
import { appleBusinessSetupSectionId } from '../settings-directory/settings-directory'
import { AppleBusinessSetup } from './AppleBusinessSetup'
import { setupConnectorAnchor } from './SetupReturnLink'

const purpose = {
  'push-certificate': 'Required for Apple MDM',
  'identity-provider': 'Required for console sign-in',
  'ade-token': 'For Automated Device Enrolment only',
  'service-certificates': 'Optional',
  'enrolment-issuer': 'Signs each device’s enrolment identity',
  'notification-sink': 'Optional',
  'apps-token': 'Optional',
} as const satisfies Record<ConnectorRow['id'], string>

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
  const { hash } = useLocation()
  useEffect(() => {
    if (hash.startsWith('#connector-'))
      document
        .getElementById(hash.slice(1))
        ?.scrollIntoView({ block: 'center' })
  }, [hash])
  const required = (row: ConnectorRow) => purpose[row.id].startsWith('Required')
  return (
    <Table
      caption="Connector status"
      rowKey={(row) => row.id}
      rows={[...rows].sort(
        (left, right) => Number(required(right)) - Number(required(left)),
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

/** Settings > Setup: every connector a tenant sets up, with its status and one action. */
export function SettingsSetupPage() {
  const { rows, loading, retryPush, adeToken } = useConnectorStatus('setup')
  const { hash } = useLocation()
  useFragmentScroll({
    enabled: hash === `#${appleBusinessSetupSectionId}`,
    pending: loading,
  })
  return (
    <ListPage
      eyebrow="Settings"
      title="Setup"
      description="Commission required connections and check optional services."
      about={
        <>
          <p>
            Each connector shows the status this session can read, any recorded
            expiry and the next action for it.
          </p>
          <p>Use All settings to find everyday controls.</p>
        </>
      }
      filters={<SettingsFinder />}
    >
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
      <AppleBetaProgrammes read={adeToken} />
      <AppleBusinessSetup />
      <OrganisationLink />
    </ListPage>
  )
}
