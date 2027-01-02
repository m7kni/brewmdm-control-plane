import { Link } from 'react-router'
import { Badge, Panel } from '../../components'
import {
  connectorStateLabels,
  connectorStateTones,
  type ConnectorId,
  type ConnectorRow,
} from '../settings-setup/connector-status'

/**
 * The connectors the card reads and shows as steps. Service certificates are
 * left to Settings > Setup (their only read is the whole configuration list),
 * as are Apps and Books locations and ADE token status.
 */
const cardConnectors: ReadonlySet<ConnectorId> = new Set([
  'push-certificate',
  'identity-provider',
  'notification-sink',
])

/** The connectors a setup step is about: those the card reads. */
export function setupSteps(
  rows: readonly ConnectorRow[],
): readonly ConnectorRow[] {
  return rows.filter(({ id }) => cardConnectors.has(id))
}

/** Only a missing, actionable commissioning step keeps the card open. */
export function nextSetupStep(rows: readonly ConnectorRow[]) {
  // Notifications are useful after commissioning, but do not enable device management.
  return rows.find(
    (row) =>
      cardConnectors.has(row.id) &&
      row.id !== 'notification-sink' &&
      row.state === 'not-configured' &&
      row.holdsSetup &&
      row.action !== null,
  )
}

export function SetupCardBody({
  rows,
}: {
  readonly rows: readonly ConnectorRow[]
}) {
  const next = nextSetupStep(rows)
  if (next === undefined) return null
  const steps = setupSteps(rows)
  return (
    <Panel>
      <div className="dashboard-setup">
        <header className="dashboard-panel__heading">
          <h2 className="ui-panel__title">Set up BrewMDM</h2>
          <p className="dashboard-panel__description">
            {next.id === 'push-certificate'
              ? 'For a Mac, set up Apple push, then go to Devices > Add devices. '
              : null}
            Linux agents can enrol without an Apple push certificate.
          </p>
          <Link to="/settings">Open Settings &gt; Setup</Link>
        </header>
        <ol className="dashboard-onboarding">
          {steps.map((row) => (
            <li
              key={row.id}
              data-complete={row.state === 'configured'}
              data-next={row.id === next.id}
            >
              <span aria-hidden="true">
                {row.state === 'configured' ? '✓' : '○'}
              </span>
              <span>
                {row.name}{' '}
                {row.id === next.id ? (
                  <Badge tone="info">Next required step</Badge>
                ) : null}{' '}
                <Badge tone={connectorStateTones[row.state]}>
                  {connectorStateLabels[row.state]}
                </Badge>
              </span>
              {row.id !== next.id || row.action === null ? null : (
                <div className="dashboard-onboarding__action">
                  <p className="dashboard-panel__description">
                    {row.id === 'push-certificate'
                      ? 'Required for Apple devices. '
                      : null}
                    {row.detail}
                  </p>
                  <Link to={row.action.href}>{row.action.label}</Link>
                </div>
              )}
            </li>
          ))}
        </ol>
      </div>
    </Panel>
  )
}
