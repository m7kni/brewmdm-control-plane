import { useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Field, Panel, QueryBoundary } from '../../components'
import {
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'
import { DocumentationLink } from '../../components/documentation-link'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createRuntimeSettingsApi,
  runtimeSettingSaveMessage,
  type RuntimeSetting,
  type RuntimeSettingsApi,
} from '../runtime-settings/runtime-settings-api'
import { appleBusinessSetupSectionId } from '../settings-directory/settings-directory'

const defaultApi = createRuntimeSettingsApi()
const bindingKey = 'mdm.appleBusiness.binding'

/** Only the service ID and filesystem-safe version go to the settings API. */
export function AppleBusinessSetup() {
  const { hasCapability } = useCapabilities()
  return hasCapability('governance.read') ? <ConnectionPanel /> : null
}

function ConnectionPanel() {
  const [confirmed, setConfirmed] = useState<RuntimeSetting | null>(null)
  const query = useConsoleQuery({
    key: 'apple-business-connection',
    load: (signal) => defaultApi.read(signal),
    missing: 'Apple Business connection',
  })
  return (
    <section
      id={appleBusinessSetupSectionId}
      aria-label="Apple Business connection"
    >
      <Panel>
        <h2>Service registration</h2>
        <p>
          Connect the Apple Business device management service this control
          plane syncs with. This is separate from the Automated Device Enrolment
          token.
        </p>
        <p>
          The key file stays on the host.{' '}
          <DocumentationLink href={connectorGuideHrefs.appleBusiness}>
            Open the key file and restart instructions
          </DocumentationLink>
          .
        </p>
        <Button variant="secondary" onClick={query.reload}>
          Refresh connection
        </Button>
        <QueryBoundary
          state={query.state}
          subject="Apple Business connection"
          onRetry={query.reload}
          capability="governance.read"
          empty={{ when: () => false, view: null }}
        >
          {(view) => {
            const listed = view.settings.find(({ key }) => key === bindingKey)
            const feature = view.features.find(
              ({ id }) => id === 'apple-business',
            )
            if (listed === undefined || feature === undefined)
              return (
                <p>
                  This server does not publish an Apple Business connection.
                </p>
              )
            const setting =
              confirmed && confirmed.revision > listed.revision
                ? confirmed
                : listed
            const canWrite =
              query.state.status === 'ready' &&
              !query.state.refreshing &&
              view.writeAvailable &&
              setting === listed
            return (
              <>
                {confirmed?.revision === setting.revision ? (
                  <p role="status">
                    Change saved. Restart the control plane to apply it.
                  </p>
                ) : null}
                <p>{feature.detail}</p>
                {feature.prerequisite?.kind === 'start-up' ? (
                  <p>
                    Deployment prerequisite:{' '}
                    <code>{feature.prerequisite.keys.join(', ')}</code>.
                  </p>
                ) : null}
                <AppleBusinessConnectionForm
                  key={setting.revision}
                  setting={setting}
                  canConnect={canWrite && feature.prerequisite == null}
                  canDisconnect={canWrite}
                  api={defaultApi}
                  onSaved={(saved) => {
                    setConfirmed(saved)
                    query.reload()
                  }}
                />
              </>
            )
          }}
        </QueryBoundary>
      </Panel>
    </section>
  )
}

export function AppleBusinessConnectionForm({
  setting,
  canConnect,
  canDisconnect,
  api,
  onSaved,
}: {
  readonly setting: RuntimeSetting
  readonly canConnect: boolean
  readonly canDisconnect: boolean
  readonly api: Pick<RuntimeSettingsApi, 'update' | 'reset'>
  readonly onSaved: (saved: RuntimeSetting) => void
}) {
  const saved = typeof setting.value === 'string' ? setting.value : ''
  const [savedService = '', savedVersion = ''] = saved.split('@')
  const [service, setService] = useState(savedService)
  const [version, setVersion] = useState(savedVersion)
  const [saving, setSaving] = useState(false)
  const [confirmDisconnect, setConfirmDisconnect] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  const nextService = service.trim()
  const nextVersion = version.trim()
  const inputIsValid = [nextService, nextVersion].every(
    (part) => /^[A-Za-z0-9._-]+$/.test(part) && part !== '.' && part !== '..',
  )
  const next = `${nextService}@${nextVersion}`
  const dirty = service !== savedService || version !== savedVersion
  useUnsavedChanges(dirty)
  useBusyOverlay(saving)
  async function save(disconnect: boolean) {
    setFailure(null)
    setSaving(true)
    try {
      const updated = disconnect
        ? await api.reset(setting.key, setting.revision)
        : await api.update(setting.key, next, setting.revision)
      onSaved(updated)
    } catch (error) {
      const result = runtimeSettingSaveMessage(error)
      setFailure(
        result.conflict
          ? 'The connection changed in another session. Refresh before trying again.'
          : result.message,
      )
    } finally {
      setSaving(false)
    }
  }
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        if (canConnect && !saving && inputIsValid && next !== saved)
          void save(false)
      }}
    >
      <Field id="apple-business-service" label="Device management service ID">
        <input
          value={service}
          onChange={(event) => setService(event.target.value)}
          disabled={!canConnect || saving}
        />
      </Field>
      <Field
        id="apple-business-key-version"
        label="Key file version"
        hint="Use the version named by the private file, not the path or signing key."
      >
        <input
          value={version}
          onChange={(event) => setVersion(event.target.value)}
          disabled={!canConnect || saving}
        />
      </Field>
      {canConnect ? (
        <div className="flex flex-wrap gap-2">
          <Button
            type="submit"
            disabled={saving || !inputIsValid || next === saved}
          >
            {saved === '' ? 'Save connection' : 'Save connection changes'}
          </Button>
          {dirty ? (
            <Button
              variant="secondary"
              disabled={saving}
              onClick={() => {
                setService(savedService)
                setVersion(savedVersion)
                setFailure(null)
              }}
            >
              Cancel edit
            </Button>
          ) : null}
        </div>
      ) : null}
      {canDisconnect && saved !== '' ? (
        confirmDisconnect ? (
          <div>
            <p>
              Sync and key expiry checks stop after restart. This does not
              remove enrolled devices or revoke the key in Apple Business.
            </p>
            <Button
              variant="secondary"
              disabled={saving}
              onClick={() => void save(true)}
            >
              Confirm disconnect
            </Button>
            <Button
              variant="secondary"
              disabled={saving}
              onClick={() => setConfirmDisconnect(false)}
            >
              Cancel
            </Button>
          </div>
        ) : (
          <Button
            variant="secondary"
            disabled={saving}
            onClick={() => setConfirmDisconnect(true)}
          >
            Disconnect
          </Button>
        )
      ) : null}
      {failure === null ? null : <p role="alert">{failure}</p>}
    </form>
  )
}
