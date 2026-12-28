import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { FactList, Panel, QueryBoundary, Timestamp } from '../../components'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  definitionFilesText,
  installationText,
  rolloutCell,
} from './app-auto-patch-mac'
import {
  createThirdPartyPatcherApi,
  type DeviceAppAutoPatch,
} from './third-party-patcher-api'

type DeviceApi = Pick<ReturnType<typeof createThirdPartyPatcherApi>, 'device'>
const defaultApi: DeviceApi = createThirdPartyPatcherApi()

const scopeLabels: Readonly<Record<string, string>> = {
  assigned: 'Assigned',
  unassigned: 'Not assigned',
  excluded: 'Excluded',
  'rollout-disabled': 'Assigned, but rollout is off',
  'review-required': 'Assigned, but a new review is needed',
  conflict: 'Assignments conflict',
}

const titleStates: Record<
  DeviceAppAutoPatch['titles'][number]['state'],
  string
> = {
  reserved: 'starting',
  active: 'may be updated',
  stopping: 'stopping',
}

/** App Auto-Patch on one Mac, on its device record. */
export function DeviceAppAutoPatchPanel({
  enrolmentId,
  api = defaultApi,
}: {
  readonly enrolmentId: string
  readonly api?: DeviceApi
}) {
  const capabilities = useCapabilities()
  const query = useConsoleQuery({
    key: `device-app-auto-patch-${enrolmentId}`,
    load: (signal) => api.device(enrolmentId, signal),
    missing: 'App Auto-Patch on this Mac',
  })
  return (
    <Panel>
      <section aria-labelledby="device-app-auto-patch-title">
        <h2 id="device-app-auto-patch-title">App Auto-Patch</h2>
        <QueryBoundary
          state={query.state}
          subject="App Auto-Patch on this Mac"
          capability="fleet.read"
          unchanged="Nothing is known about App Auto-Patch here until it loads."
          onRetry={query.reload}
          // An unassigned Mac still has a status worth showing.
          empty={{ when: () => false, view: null }}
        >
          {(mac) => <DeviceAppAutoPatchFacts mac={mac} />}
        </QueryBoundary>
        {consoleLinkVisible('third-party-patcher', capabilities) ? (
          <p>
            <Link to={consoleHref('third-party-patcher')}>
              App Auto-Patch settings and assignments
            </Link>
          </p>
        ) : null}
      </section>
    </Panel>
  )
}

export function DeviceAppAutoPatchFacts({
  mac,
}: {
  readonly mac: DeviceAppAutoPatch
}) {
  return (
    <FactList
      label="App Auto-Patch on this Mac"
      items={[
        {
          key: 'scope',
          label: 'Assignment',
          value: scopeLabels[mac.state] ?? mac.state.replaceAll('-', ' '),
        },
        { key: 'installed', label: 'Installed', value: installationText(mac) },
        { key: 'rollout', label: 'Rollout', value: rolloutCell(mac) },
        {
          key: 'titles',
          label: 'Titles managed',
          value:
            mac.titles.length === 0
              ? 'None'
              : mac.titles
                  .map(
                    ({ displayName, state, publisherChange }) =>
                      `${displayName} (${publisherChange === null ? titleStates[state] : 'publisher changed'})`,
                  )
                  .join(', '),
        },
        ...mac.titles.flatMap(({ itemId, displayName, publisherChange }) =>
          publisherChange === null
            ? []
            : [
                {
                  key: `publisher-${itemId}`,
                  label: `Replace ${displayName}`,
                  value: publisherChange,
                },
              ],
        ),
        {
          key: 'definitions',
          label: 'Definition files',
          value: definitionFilesText(mac),
        },
        {
          key: 'report',
          label: 'Last report',
          value:
            mac.lastReportAt === null ? null : (
              <Timestamp value={{ kind: 'rfc3339', value: mac.lastReportAt }} />
            ),
        },
      ]}
    />
  )
}
