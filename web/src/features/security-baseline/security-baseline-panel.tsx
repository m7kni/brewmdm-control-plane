import { useCallback, useEffect, useId, useRef, useState } from 'react'
import {
  createOwnerApiClient,
  OwnerApiError,
  type MDMSecurityBaselineRead,
  type MDMSecurityControl,
  type FirewallSettings,
} from '../../admin-api'
import {
  Button,
  DataErrorState,
  DataLoadingState,
  Panel,
  Timestamp,
} from '../../components'

const api = createOwnerApiClient()
const controlLabels: Readonly<Record<MDMSecurityControl['control'], string>> = {
  passcode: 'Passcode',
  'disk-management': 'Disk management mount restrictions',
  'background-tasks': 'Background-task registration',
  firewall: 'Firewall inventory',
  gatekeeper: 'Gatekeeper',
  'system-extension': 'System-extension activation',
  'managed-login-item': 'Managed login-item registration',
  notifications: 'Notifications',
}

export function SecurityBaselinePanel({
  deviceId,
}: {
  readonly deviceId: string
}) {
  const [read, setRead] = useState<MDMSecurityBaselineRead | null>(null)
  const [loading, setLoading] = useState(true)
  const [failure, setFailure] = useState<OwnerApiError | null>(null)
  const generation = useRef(0)
  const title = useId()
  const load = useCallback(async () => {
    const current = ++generation.current
    setLoading(true)
    setFailure(null)
    setRead(null)
    try {
      const value = await api.getDeviceSecurityBaseline(deviceId)
      if (current === generation.current) setRead(value)
    } catch (error) {
      if (current === generation.current)
        setFailure(error instanceof OwnerApiError ? error : new OwnerApiError())
    } finally {
      if (current === generation.current) setLoading(false)
    }
  }, [deviceId])
  useEffect(() => {
    const generationRef = generation
    const current = generationRef.current
    void Promise.resolve().then(() => {
      if (current === generationRef.current) void load()
    })
    return () => {
      generationRef.current++
    }
  }, [load])
  return (
    <section aria-labelledby={title}>
      <header className="fleet-section__header">
        <h2 id={title} className="fleet-section__title">
          Security baseline resulting state
        </h2>
        <Button variant="secondary" onClick={() => void load()}>
          Refresh security baseline
        </Button>
      </header>
      <p className="fleet-muted">
        Registration is not running, successful execution or enforcement.
        Profile installation and declaration acceptance do not prove resulting
        state. These observations are not a compliance or freshness verdict.
      </p>
      {loading ? (
        <DataLoadingState label="Loading security baseline" rows={8} />
      ) : failure !== null ? (
        <DataErrorState
          subject="security baseline"
          unchanged="The complete security-baseline read is unavailable. No stale observations are shown."
          statusCode={failure.status ?? undefined}
          failure={failure.failure ?? undefined}
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : read === null || read.status === 'unavailable' ? (
        <Panel>
          <p>No correlated MDM readback is available.</p>
        </Panel>
      ) : (
        read.channels.map((channel) => (
          <Panel key={channel.enrolmentId}>
            <h3>
              {channel.channel === 'device' ? 'Device channel' : 'User channel'}{' '}
              resulting observations
            </h3>
            <p>Enrolment: {channel.enrolmentId}</p>
            {channel.baseline.controls.map((control) => (
              <ControlObservation key={control.control} control={control} />
            ))}
          </Panel>
        ))
      )}
    </section>
  )
}

function ControlObservation({
  control,
}: {
  readonly control: MDMSecurityControl
}) {
  return (
    <section aria-label={controlLabels[control.control]}>
      <h4>{controlLabels[control.control]}</h4>
      <p>
        Availability: {control.availability}. Source:{' '}
        {control.source === 'inventory'
          ? 'SecurityInfo inventory'
          : control.source === 'ddm'
            ? 'DDM registration report'
            : 'No supported Apple resulting-state source'}
        .
      </p>
      {control.reason !== null && (
        <p>
          {control.reason === 'unsupported-apple-resulting-state'
            ? 'Unavailable: Apple does not expose a supported Mac resulting-state observation for this control in the supported release.'
            : control.reason === 'no-resulting-observation'
              ? 'Not reported. No resulting-state observation is available.'
              : control.reason === 'invalid-resulting-observation'
                ? 'Invalid observation; retained history is not usable as current evidence.'
                : 'Partial registration history; it cannot prove absence.'}
        </p>
      )}
      {control.provenance !== null && (
        <p>
          Server observation:{' '}
          <Timestamp
            value={{ kind: 'rfc3339', value: control.provenance.observedAt }}
          />
          . Path: {control.provenance.path}.{' '}
          {control.provenance.reportId === null
            ? 'Inventory receipt time, not a DDM report or device measurement.'
            : `DDM report: ${control.provenance.reportId}`}
        </p>
      )}
      {control.value?.registrations !== undefined && (
        <>
          <p>
            Registration observations only
            {control.control === 'managed-login-item'
              ? '; no universal service-management rule-enforcement claim or profile-rule attribution'
              : ''}
            .
          </p>
          {control.value.registrations.length === 0 ? (
            <p>
              {control.availability === 'reported'
                ? 'No registrations in the reported baseline.'
                : 'No retained registrations; completeness is not established.'}
            </p>
          ) : (
            <ul>
              {control.value.registrations.map((task) => (
                <li key={task.identifier}>
                  <p>
                    {task.identifier}: {task.state} ({task.type}), UID{' '}
                    {task.uid}. Path: {task.path}.
                  </p>
                  <p>
                    Element server observation:{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: task.observedAt }}
                    />
                    . Report: {task.reportId}.
                  </p>
                  {task['code-signature'] !== undefined && (
                    <p>Code signature: {task['code-signature']}</p>
                  )}
                  {task.launchd !== undefined && (
                    <p>
                      Launchd label: {task.launchd.label}. Program:{' '}
                      {task.launchd.program}. Checksum: {task.launchd.checksum}.
                    </p>
                  )}
                  {task.launchd?.['device-management'] !== undefined && (
                    <p>
                      Declaration-created launchd attribution: configuration{' '}
                      {
                        task.launchd['device-management'][
                          'configuration-identifier'
                        ]
                      }
                      ; asset{' '}
                      {task.launchd['device-management']['asset-identifier']}.
                    </p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      {control.value?.firewall !== undefined && (
        <FirewallReadback settings={control.value.firewall} />
      )}
    </section>
  )
}

function FirewallReadback({
  settings,
}: {
  readonly settings: FirewallSettings
}) {
  const boolean = (value: boolean | undefined) =>
    value === undefined ? 'Unknown (not reported)' : value ? 'Yes' : 'No'
  return (
    <>
      <dl>
        <dt>Firewall enabled</dt>
        <dd>{boolean(settings.FirewallEnabled)}</dd>
        <dt>Block all incoming</dt>
        <dd>{boolean(settings.BlockAllIncoming)}</dd>
        <dt>Stealth mode</dt>
        <dd>{boolean(settings.StealthMode)}</dd>
        <dt>Logging enabled</dt>
        <dd>{boolean(settings.LoggingEnabled)}</dd>
        <dt>Logging option</dt>
        <dd>{settings.LoggingOption ?? 'Unknown (not reported)'}</dd>
      </dl>
      <p>
        Applications:{' '}
        {settings.Applications === undefined
          ? 'Unknown (not reported)'
          : settings.Applications.length === 0
            ? 'Empty observed application inventory'
            : 'Observed application settings'}
      </p>
      {settings.Applications !== undefined && (
        <ul>
          {settings.Applications.map((app, index) => (
            <li key={index}>
              {app.Name ?? 'Name unknown'}; bundle {app.BundleID ?? 'unknown'};
              allowed: {boolean(app.Allowed)}.
            </li>
          ))}
        </ul>
      )}
    </>
  )
}
