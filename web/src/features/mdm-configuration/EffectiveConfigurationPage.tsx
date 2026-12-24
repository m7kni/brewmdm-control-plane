import { useEffect, useState } from 'react'
import { Navigate, useLocation, useParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { useOwnHeading } from '../../components/page-header-slot'
import { NotFoundPage } from '../../app/NotFoundPage'
import { ownerApi } from '../fleet/device-detail-shared'
import {
  deviceRecordHref,
  effectiveConfigurationAnchor,
} from '../device-record/device-record-addressing'
import { ProfileDeliveryIssueControl } from '../mdm-profiles/ProfileDeliveryIssueControl'
import {
  Button,
  DataLoadingState,
  StatusWord,
  Table,
  type TableColumn,
} from '../../components'
import { loadDeviceMDMIdentity } from './load-device-mdm-identity'
import type { MDMConfigurationData } from './parser'
import {
  clashText,
  effectiveRows,
  singleCopyAdvice,
  overlapRows,
  stateSummary,
  type EffectiveRow,
  type OverlapRow,
} from './effective-configuration'
import { useOverlapPayloadTitles } from './use-overlap-payload-titles'

// Effective configuration on a device (frozen frame EffectiveConfig). The read
// is the value-free enrolment configuration read; no payload value reaches this
// page, so there is nothing to mask here.

export type EffectiveConfigurationState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'unavailable' }
  | {
      readonly kind: 'loaded'
      readonly configuration: MDMConfigurationData
    }

const columns = [
  {
    key: 'name',
    header: 'Configuration',
    render: (row: EffectiveRow) => (
      <span className={row.withheld ? 'text-ink-muted' : undefined}>
        {row.name}
        {row.desired === 'absent' ? (
          <span className="text-ink-muted"> Removal requested</span>
        ) : null}
        {row.clashingPayloads.length > 0 ? (
          <span className="block">
            <StatusWord
              status="warn"
              note={`${row.clashingPayloads.join(', ')}: ${singleCopyAdvice}`}
            />
          </span>
        ) : null}
        {row.overlappingSettings.length > 0 ? (
          <span className="block">
            <StatusWord
              status="warn"
              note={`overlapping setting: ${row.overlappingSettings.join(', ')}`}
            />
          </span>
        ) : null}
      </span>
    ),
  },
  {
    key: 'kind',
    header: 'Kind',
    render: (row: EffectiveRow) => (
      <span className="font-mono">
        {row.kind}
        {row.appleType === null ? null : (
          <span className="block text-ink-muted">{row.appleType}</span>
        )}
      </span>
    ),
  },
  {
    key: 'source',
    header: 'Source',
    render: (row: EffectiveRow) => row.source,
  },
  {
    key: 'assignment',
    header: 'Source assignment',
    render: (row: EffectiveRow) => (
      <span className="font-mono">{row.assignment}</span>
    ),
  },
  {
    key: 'revision',
    header: 'Revision',
    render: (row: EffectiveRow) => (
      <span className="font-mono">{row.revision}</span>
    ),
  },
  {
    key: 'route',
    header: 'Route',
    render: (row: EffectiveRow) => (
      <span className="font-mono">{row.route}</span>
    ),
  },
  {
    key: 'state',
    header: 'State',
    render: (row: EffectiveRow) =>
      row.state === null ? (
        <>
          <StatusWord status="info" />{' '}
          <span className="text-ink-muted">
            {row.note ?? 'state not reported'}
          </span>
        </>
      ) : (
        <StatusWord
          status={
            row.state === 'OK' ? 'ok' : row.state === 'WARN' ? 'warn' : 'fail'
          }
          note={row.note ?? undefined}
        />
      ),
  },
] as const

function profileDeliveryColumn(
  enrolmentId: string,
  mayRetry: boolean,
): TableColumn<EffectiveRow> {
  return {
    key: 'issue',
    header: 'Profile delivery',
    render: (row) =>
      row.issue === undefined ? null : (
        <ProfileDeliveryIssueControl
          key={`${row.issue.failedCommandUuid}:${row.issue.state}`}
          enrolmentId={enrolmentId}
          issue={row.issue}
          mayRetry={mayRetry}
        />
      ),
  }
}

const overlapColumns = [
  {
    key: 'setting',
    header: 'Setting',
    render: (row: OverlapRow) => (
      <span className="font-mono">{row.setting}</span>
    ),
  },
  {
    key: 'sources',
    header: 'Set by',
    render: (row: OverlapRow) => (
      <ul className="m-0 list-none p-0">
        {row.sources.map((source) => (
          <li key={source}>{source}</li>
        ))}
      </ul>
    ),
  },
] as const

export function EffectiveConfigurationView({
  deviceId,
  state,
}: {
  readonly deviceId: string
  readonly state: EffectiveConfigurationState
}) {
  const back = `/devices/${encodeURIComponent(deviceId)}?tab=configuration`
  const heading = useOwnHeading()
  return (
    <section
      className="flex min-w-0 flex-col"
      role="region"
      aria-label="Effective configuration"
    >
      <header className="flex flex-wrap items-center gap-3 border-b border-border px-6 py-4">
        <Button variant="ghost" href={back}>
          Back to device
        </Button>
        <h1 ref={heading} className="m-0 text-base font-semibold">
          Effective configuration
        </h1>
      </header>
      <EffectiveConfigurationBody state={state} />
    </section>
  )
}

function EffectiveConfigurationBody({
  state,
  mayRetry = false,
}: {
  readonly state: EffectiveConfigurationState
  readonly mayRetry?: boolean
}) {
  const configuration = state.kind === 'loaded' ? state.configuration : null
  const titles = useOverlapPayloadTitles(
    configuration !== null &&
      (configuration.settingOverlaps.length > 0 ||
        configuration.singleCopyClashes.length > 0),
  )
  const rows =
    configuration === null ? [] : effectiveRows(configuration, titles)
  const summary = stateSummary(rows)
  return (
    <>
      {state.kind === 'loading' ? (
        <DataLoadingState label="Loading effective configuration" rows={3} />
      ) : state.kind === 'failed' ? (
        <p role="alert" className="px-6 py-8">
          <StatusWord status="fail" /> Effective configuration could not be
          loaded. Nothing was changed. Try again in a moment.
        </p>
      ) : state.kind === 'unavailable' ? (
        <p className="px-6 py-8">
          Effective configuration is unavailable: this device has no persisted
          MDM device channel.
        </p>
      ) : (
        <>
          <p className="m-0 px-6 py-3 text-sm text-ink-muted">
            Each entry names the source it came from. Withheld changes are not
            sent. Accepted generation {state.configuration.acceptedGeneration}
            {state.configuration.pending &&
            state.configuration.evaluation?.status !== 'conflict'
              ? '; evaluation or delivery work is pending.'
              : '.'}{' '}
            A state shows only a status report of the device&apos;s current
            authentication generation; delivery is not proof of application.
          </p>
          {state.configuration.evaluation?.status === 'conflict' ? (
            <LayerConflicts conflicts={state.configuration.conflicts} />
          ) : null}
          <p className="m-0 px-6 pb-3 text-sm">
            {summary.fail} FAIL, {summary.warn} WARN, {summary.ok} OK of{' '}
            {summary.total} recorded sources; {summary.unreported} with no
            reported state.
          </p>
          <Table
            caption="Effective configuration sources"
            columns={[
              ...columns,
              ...(rows.some((row) => row.issue !== undefined)
                ? [
                    profileDeliveryColumn(
                      state.configuration.enrolmentId,
                      mayRetry,
                    ),
                  ]
                : []),
            ]}
            rows={rows}
            rowKey={(row) => row.id}
            empty="No configuration sources are recorded for this device."
          />
          <SettingOverlaps
            configuration={state.configuration}
            titles={titles}
          />
        </>
      )}
    </>
  )
}

function LayerConflicts({
  conflicts,
}: {
  readonly conflicts: MDMConfigurationData['conflicts']
}) {
  return (
    <section aria-label="Profile layer conflicts" className="px-6 pb-3 text-sm">
      <p>
        <StatusWord status="warn" /> A profile layer conflict blocked this
        evaluation. No changes from it were sent. Any previously accepted
        configuration was retained.
      </p>
      {conflicts.map(({ key, claimants }) => (
        <div key={key}>
          <h3 className="font-mono break-all">{key}</h3>
          <ul>
            {claimants.map(({ assignmentId, revision }) => (
              <li key={`${assignmentId}:${revision}`}>
                Assignment {assignmentId}, revision {revision}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </section>
  )
}

// Settings two or more assigned payloads both set. A warning only: Apple's
// rules for each setting decide the device's value and nothing was refused.
function SettingOverlaps({
  configuration,
  titles,
}: {
  readonly configuration: MDMConfigurationData
  readonly titles: ReadonlyMap<string, string> | undefined
}) {
  const rows = overlapRows(configuration, titles)
  return (
    <section
      className="flex min-w-0 flex-col"
      role="region"
      aria-label="Overlapping settings"
    >
      <h3 className="m-0 px-6 pt-4 pb-1 text-sm font-semibold">
        Overlapping settings
      </h3>
      {configuration.singleCopyClashes.map((clash) => (
        <p className="m-0 px-6 pb-3 text-sm" key={clash.payloadType}>
          <StatusWord status="warn" /> {clashText(clash, titles)}
        </p>
      ))}
      {rows.length === 0 &&
      configuration.singleCopyClashes.length > 0 ? null : rows.length === 0 ? (
        <p className="m-0 px-6 pb-3 text-sm text-ink-muted">
          No setting is set by more than one assigned declaration or profile.
        </p>
      ) : (
        <>
          <p className="m-0 px-6 pb-3 text-sm">
            <StatusWord status="warn" /> {rows.length} setting
            {rows.length === 1 ? ' is' : 's are'} set by more than one assigned
            declaration or profile. Apple&apos;s rules for each setting decide
            the value on the device; no assignment was refused.
            {configuration.settingOverlapsTruncated
              ? ' More overlaps exist than are listed here.'
              : ''}
          </p>
          <Table
            caption="Overlapping settings"
            columns={overlapColumns}
            rows={rows}
            rowKey={(row) => row.id}
            empty="No setting is set by more than one assigned declaration or profile."
          />
        </>
      )}
    </section>
  )
}

export function EffectiveConfigurationPage() {
  const { deviceId } = useParams()
  const { hasCapability } = useCapabilities()
  if (deviceId === undefined || !hasCapability('fleet.read'))
    return <NotFoundPage subject="page" />
  return (
    <Navigate
      replace
      to={`${deviceRecordHref('agent', deviceId, 'configuration')}#${effectiveConfigurationAnchor}`}
    />
  )
}

type EffectiveConfigurationTarget =
  | { readonly deviceId: string; readonly enrolmentId?: never }
  | { readonly enrolmentId: string; readonly deviceId?: never }

export function EffectiveConfigurationSection(
  target: EffectiveConfigurationTarget,
) {
  return (
    <EffectiveConfigurationRead
      key={target.enrolmentId ?? target.deviceId}
      {...target}
    />
  )
}

function EffectiveConfigurationRead({
  deviceId,
  enrolmentId,
}: EffectiveConfigurationTarget) {
  const { hasCapability } = useCapabilities()
  const { hash } = useLocation()
  const [attempt, setAttempt] = useState(0)
  const [state, setState] = useState<EffectiveConfigurationState>({
    kind: 'loading',
  })
  useEffect(() => {
    if (hash === `#${effectiveConfigurationAnchor}`)
      document.getElementById(effectiveConfigurationAnchor)?.scrollIntoView()
  }, [hash])
  useEffect(() => {
    let active = true
    void (async () => {
      try {
        const id =
          deviceId === undefined
            ? enrolmentId
            : await loadDeviceMDMIdentity(ownerApi, deviceId)
        if (!active) return
        if (id === null) return setState({ kind: 'unavailable' })
        const configuration = await ownerApi.getMDMConfiguration(id)
        if (active) setState({ kind: 'loaded', configuration })
      } catch {
        if (active) setState({ kind: 'failed' })
      }
    })()
    return () => {
      active = false
    }
  }, [deviceId, enrolmentId, attempt])
  return (
    <section
      id={effectiveConfigurationAnchor}
      className="flex min-w-0 flex-col"
      role="region"
      aria-labelledby="effective-configuration-heading"
    >
      <div className="flex items-center gap-3 px-6 py-3">
        <h2
          id="effective-configuration-heading"
          className="m-0 text-base font-semibold"
        >
          Effective configuration
        </h2>
        <Button
          variant="secondary"
          disabled={state.kind === 'loading'}
          onClick={() => {
            setState({ kind: 'loading' })
            setAttempt((value) => value + 1)
          }}
        >
          Refresh evidence
        </Button>
      </div>
      <EffectiveConfigurationBody
        state={state}
        mayRetry={hasCapability('operations.create')}
      />
    </section>
  )
}
