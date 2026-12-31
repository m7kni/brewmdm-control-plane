import type {
  MDMFleetEnrolmentDetail,
  MDMInstalledApplication,
  MDMInstalledApplications,
} from '../../admin-api'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Panel, Table, Timestamp } from '../../components'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  appBlockHref,
  blockableBundleId,
  canDraftAppBlock,
} from '../mdm-configuration/app-block'
import './installed-applications.css'

// The row key is the list position, so a repeated identifier can never
// collide; it is never shown.
const rowKeyField = '_row'

// Keys shown in their own column; every other reported key is listed under
// the row's remaining fields, by its Apple response key name.
const columnKeys = new Set([
  'Identifier',
  'Name',
  'ShortVersion',
  'Version',
  rowKeyField,
])

/** InstalledApplicationList does not identify the deployment that produced it. */
export function ApplicationInventorySources({
  enrolment,
  personallyOwned,
}: Pick<MDMFleetEnrolmentDetail, 'enrolment' | 'personallyOwned'>) {
  const session = useCapabilities()
  if (!session.hasCapability('fleet.read')) return null
  if (enrolment.platform === 'ios')
    return (
      <p>
        Installed app inventory does not identify a managed app declaration or
        its revision.
        {consoleLinkVisible('mdm-apps-catalogue', session) ? (
          <>
            {' '}
            <Link to={consoleHref('mdm-apps-catalogue')}>
              Browse Apps catalogue
            </Link>{' '}
            for assignments and managed app reports.
          </>
        ) : null}
      </p>
    )
  if (enrolment.platform !== 'macos') return null
  return (
    <p>
      Installed app inventory does not identify a signed installer or catalogue
      revision.{' '}
      <Link to={consoleHref('mdm-package-catalogue')}>
        Browse Signed packages
      </Link>{' '}
      for catalogue assignments and their results.
      {!personallyOwned ? (
        <>
          {' '}
          <Link
            to={deviceRecordHref(
              'enrolment',
              enrolment.enrolmentId,
              'configuration',
              { section: 'packages' },
            )}
          >
            View package delivery history on this Mac
          </Link>
          .
        </>
      ) : null}
    </p>
  )
}

export function InstalledApplications({
  applications,
  personallyOwned,
  enrolmentId,
}: {
  readonly applications: MDMInstalledApplications
  readonly personallyOwned: boolean
  readonly enrolmentId: string
}) {
  const session = useCapabilities()
  const canBlock =
    !personallyOwned &&
    canDraftAppBlock(session.hasCapability) &&
    consoleLinkVisible('mdm-configuration-new', session)
  const rows: readonly MDMInstalledApplication[] = applications.items.map(
    (app, index) => ({
      ...app,
      [rowKeyField]: String(index),
    }),
  )
  return (
    <section
      className="installed-applications"
      aria-label="Installed applications"
    >
      <Panel>
        <h2>Installed applications</h2>
        <p>
          {personallyOwned
            ? 'User Enrollment reports managed applications only.'
            : 'Managed and unmanaged applications from the last acknowledged InstalledApplicationList report.'}
        </p>
        {applications.status === 'unavailable' ? (
          <p>No acknowledged installed-application report is available.</p>
        ) : (
          <>
            <p>
              Observed:{' '}
              {applications.observedAt !== null && (
                <Timestamp
                  value={{ kind: 'rfc3339', value: applications.observedAt }}
                />
              )}
            </p>
            {applications.status === 'invalid' ? (
              <p>
                The last report could not be stored as a complete list (
                {applications.observedCount} entries reported); installed
                applications are unknown.
              </p>
            ) : (
              <Table
                caption="Installed application entries"
                rows={rows}
                rowKey={(row) => String(row[rowKeyField])}
                empty={
                  personallyOwned
                    ? 'No managed applications reported.'
                    : 'Reported empty list.'
                }
                columns={[
                  {
                    key: 'Name',
                    header: 'Name',
                    render: (app) => (
                      <span className="installed-applications__value">
                        {fieldText(app, 'Name')}
                      </span>
                    ),
                  },
                  {
                    key: 'Identifier',
                    header: 'Bundle ID',
                    render: (app) => (
                      <span className="installed-applications__value ui-machine-value">
                        {app.Identifier}
                      </span>
                    ),
                  },
                  {
                    key: 'Version',
                    header: 'Version',
                    render: (app) => (
                      <span className="installed-applications__value">
                        {app.ShortVersion === undefined
                          ? fieldText(app, 'Version')
                          : app.Version !== undefined &&
                              app.Version !== app.ShortVersion
                            ? `${app.ShortVersion} (${app.Version})`
                            : String(app.ShortVersion)}
                      </span>
                    ),
                  },
                  {
                    key: 'Source',
                    header: 'Managed / source',
                    render: (app) => (
                      <details>
                        <summary>
                          {personallyOwned ? 'Managed' : 'Device inventory'}
                        </summary>
                        <dl>
                          {Object.entries(app)
                            .filter(([key]) => !columnKeys.has(key))
                            .map(([key, value]) => (
                              <div key={key}>
                                <dt>{key}</dt>
                                <dd>{String(value)}</dd>
                              </div>
                            ))}
                        </dl>
                      </details>
                    ),
                  },
                  ...(canBlock
                    ? [
                        {
                          key: 'actions',
                          header: 'Actions',
                          render: (app: MDMInstalledApplication) =>
                            blockableBundleId(app.Identifier) ? (
                              <Link
                                to={appBlockHref(app.Identifier, enrolmentId)}
                              >
                                Block app
                              </Link>
                            ) : null,
                        },
                      ]
                    : []),
                ]}
              />
            )}
          </>
        )}
      </Panel>
    </section>
  )
}

function fieldText(app: MDMInstalledApplication, key: string): string {
  const value = app[key]
  return value === undefined ? 'Not reported' : String(value)
}
