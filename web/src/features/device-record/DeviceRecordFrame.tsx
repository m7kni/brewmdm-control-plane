import { UnsavedQuery } from '../../components/unsaved-changes'
import { useEffect, type ReactNode, type Ref } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'

import { Badge, EmptyState, IdentifierCopy } from '../../components'
import { activityOriginAfterDevice } from '../operations/activity-links'
import {
  deviceRecordHref,
  deviceRecordReturnTo,
} from './device-record-addressing'
import type {
  DeviceRecordFact,
  DeviceRecordManagement,
  DeviceRecordModel,
} from './device-record-model'
import {
  canonicalDeviceRecordSearch,
  deviceRecordNotApplicableCopy,
  deviceRecordTabSearch,
  recordSectionAt,
  recordTabAt,
  type DeviceRecordTabId,
} from './device-record-tabs'
import { useDeviceRecordTitle } from './device-record-title'
import './device-record.css'

export interface DeviceRecordFrameProps {
  readonly model: DeviceRecordModel
  readonly actionPanel?: ReactNode
  readonly connections?: boolean
  /** Called only for the active tab, and only when that tab applies. */
  readonly renderTab: (tab: DeviceRecordTabId) => ReactNode
  readonly headingRef?: Ref<HTMLHeadingElement>
}

const managementLabels: Readonly<Record<DeviceRecordManagement, string>> = {
  agent: 'BrewMDM agent',
  mdm: 'MDM',
  ade: 'Automated Device Enrolment',
  'ade-pending': 'ADE pending',
}

const identifierLabels: Readonly<Record<DeviceRecordModel['source'], string>> =
  {
    agent: 'Device ID',
    enrolment: 'Enrolment ID',
    automated: 'ADE record ID',
  }

function RecordFacts({
  facts,
  source,
}: {
  readonly facts: readonly DeviceRecordFact[]
  readonly source: DeviceRecordModel['source']
}) {
  return (
    <dl className="device-record__facts">
      {facts.map((fact) => (
        <div className="device-record__fact" key={fact.id}>
          <dt>{fact.label}</dt>
          <dd>
            {fact.value}
            {source === 'agent' && fact.id === 'last-seen'
              ? ' (agent activity)'
              : null}
            {source === 'automated' && fact.id === 'last-sync'
              ? ' (ADE sync, not device contact)'
              : null}
          </dd>
        </div>
      ))}
    </dl>
  )
}

export function DeviceRecordReturnLink({
  inventoryFallback = false,
  className,
}: {
  readonly inventoryFallback?: boolean
  readonly className?: string
} = {}) {
  const location = useLocation()
  const returnTo =
    deviceRecordReturnTo(
      new URLSearchParams(location.search).get('returnTo'),
    ) ??
    (typeof location.state?.fleetReturnTo === 'string'
      ? deviceRecordReturnTo(location.state.fleetReturnTo)
      : null) ??
    (typeof location.state?.fleetSearch === 'string'
      ? deviceRecordReturnTo(
          `/devices?${location.state.fleetSearch.replace(/^\?/u, '')}`,
        )
      : null)
  if (returnTo === null && !inventoryFallback) return null
  const destination = returnTo ?? '/devices'
  const group = destination.startsWith('/devices/groups/')
  const label =
    group && !inventoryFallback
      ? 'Back to group members'
      : !inventoryFallback
        ? 'Back to results'
        : destination.split(/[?#]/u, 1)[0] === '/devices'
          ? 'Back to devices'
          : 'Return to results'
  return (
    <Link
      className={className}
      to={destination}
      state={
        group
          ? { groupList: location.state?.groupList }
          : activityOriginAfterDevice(destination, location.state)
      }
    >
      {label}
    </Link>
  )
}

function recordEditorIdentity(parameters: URLSearchParams, hash = ''): string {
  const search = parameters.toString()
  const tab = recordTabAt(search, hash)
  if (tab !== 'configuration') return tab
  return `${tab}:${recordSectionAt(search, hash) ?? 'assignments'}`
}

export function DeviceRecordFrame({
  model,
  actionPanel,
  connections = false,
  renderTab,
  headingRef,
}: DeviceRecordFrameProps) {
  useDeviceRecordTitle(model)
  const location = useLocation()
  const navigate = useNavigate()
  const activeTab = recordTabAt(location.search, location.hash)
  const canonicalSearch = canonicalDeviceRecordSearch(
    location.search,
    location.hash,
  )

  useEffect(() => {
    if (canonicalSearch === null) return
    void navigate(
      { search: canonicalSearch, hash: location.hash },
      { replace: true, state: location.state },
    )
  }, [canonicalSearch, location.hash, location.state, navigate])

  const applicability = model.tabs.find(
    (tab) => tab.id === activeTab,
  )?.applicability
  const pathname = deviceRecordHref(model.source, model.id)
  const tabs =
    model.source === 'enrolment' &&
    (model.platform === 'ios' || model.platform === 'ipados')
      ? model.tabs.filter((tab) => tab.id !== 'attributes')
      : model.tabs
  const notApplicable =
    applicability?.applicable === false
      ? deviceRecordNotApplicableCopy(
          activeTab,
          applicability.missing,
          model.platform,
          model.platformLabel,
        )
      : null

  return (
    <div className="device-record">
      <header className="device-record__summary">
        <DeviceRecordReturnLink />
        <div className="device-record__header">
          <div className="device-record__identity">
            <h1
              className="device-record__title ui-machine-value"
              ref={headingRef}
              tabIndex={-1}
              title={model.title}
            >
              {model.title}
            </h1>
            <p className="device-record__subtitle">{model.subtitle}</p>
            <div className="device-record__channels">
              <Badge tone="neutral">{model.platformLabel}</Badge>
              {connections ? (
                <ul
                  aria-label="Connections"
                  className="device-record__channels"
                >
                  {model.managementChannels.map((channel) => (
                    <li key={channel}>
                      <Badge tone="neutral">{managementLabels[channel]}</Badge>
                    </li>
                  ))}
                </ul>
              ) : (
                model.managementChannels.map((channel) => (
                  <Badge key={channel} tone="neutral">
                    {managementLabels[channel]}
                  </Badge>
                ))
              )}
            </div>
          </div>
          {model.actions === null ? null : (
            <div className="device-record__actions">{model.actions}</div>
          )}
        </div>
        {model.facts.length === 0 ? null : (
          <RecordFacts facts={model.facts} source={model.source} />
        )}
        <details>
          <summary>More device facts</summary>
          <dl className="device-record__identifiers">
            {[
              { label: identifierLabels[model.source], value: model.id },
              ...model.identifiers,
            ].map(({ label, value }) => (
              <div key={label}>
                <dt>{label}</dt>
                <dd>
                  <IdentifierCopy value={value} label={label} />
                </dd>
              </div>
            ))}
          </dl>
          {model.moreFacts.length === 0 ? null : (
            <RecordFacts facts={model.moreFacts} source={model.source} />
          )}
        </details>
      </header>

      {actionPanel}

      <nav className="console-navigation__tabs" aria-label="Device record tabs">
        <ul className="console-navigation__tab-list">
          {tabs.map((tab) => (
            <li key={tab.id}>
              <Link
                className={
                  activeTab === tab.id
                    ? 'console-navigation__tab-link console-navigation__tab-link--active'
                    : 'console-navigation__tab-link'
                }
                to={{
                  pathname,
                  search: deviceRecordTabSearch(location.search, tab.id),
                }}
                state={location.state}
                aria-current={activeTab === tab.id ? 'page' : undefined}
              >
                {tab.label}
              </Link>
            </li>
          ))}
        </ul>
      </nav>

      <div className="device-record__body">
        {notApplicable !== null && applicability?.applicable === false ? (
          <div data-device-record-missing={applicability.missing}>
            <EmptyState
              title={notApplicable.title}
              description={notApplicable.description}
            />
          </div>
        ) : (
          <UnsavedQuery value={recordEditorIdentity}>
            {renderTab(activeTab)}
          </UnsavedQuery>
        )}
      </div>
    </div>
  )
}
