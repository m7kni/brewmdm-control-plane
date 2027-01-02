import { NativeSelect } from '@m7kni/ui'
import { useEffect, useState } from 'react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { FleetTrends } from '../dashboard/fleet-trends'
import type { Device } from '../mdm-posture/posture-api'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  deviceListPlatformLabels,
  type AllDevicesRow,
} from '../fleet/all-devices-model'
import {
  Button,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  ListPage,
  Panel,
  QueryBoundary,
  RefreshButton,
  Skeleton,
  Table,
  Timestamp,
} from '../../components'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { changedParameters } from '../../lib/url-parameters'
import { useConsoleQuery } from '../../lib/use-console-query'
import './compliance-findings.css'
import {
  loadComplianceSources,
  type ComplianceSourceName,
  type ComplianceSources,
} from './compliance-api'
import {
  baselineDriftRule,
  complianceDevicesHref,
  complianceOutcomeLabels,
  complianceOutcomes,
  complianceRules,
  complianceSelectionParameter,
  countRule,
  filterByCompliance,
  parseComplianceSelection,
  postureRules,
  postureStateOf,
  ruleFilter,
  ruleSetDefinitions,
  type ComplianceOutcome,
  type ComplianceRule,
  type ComplianceSelection,
  type RuleCounts,
  type RuleFilter,
  type RuleSetDefinition,
} from './compliance-model'
import {
  evidenceText,
  osVersionBoundsText,
  ruleReasonText,
  postureResultAnchor,
  platformDelayIsUnset,
  platformLabel,
  updateDelayHref,
  updateDelayPlatforms,
  type UpdateDelayPlatform,
} from '../mdm-posture/presentation'

function sourceOf(rule: ComplianceRule): ComplianceSourceName {
  if (rule.key === baselineDriftRule.key) return 'declaration-drift'
  if (rule.ruleSet === 'conformance') return 'conformance'
  if (rule.ruleSet === 'policy-deviations') return 'deviations'
  return 'posture'
}

/** A count is null when the evidence this rule counts from could not be loaded. */
interface OverviewRow {
  readonly rule: ComplianceRule
  readonly ruleSet: RuleSetDefinition | undefined
  readonly passing: number | null
  readonly failing: number | null
  readonly unknown: number | null
  readonly sourceTime: string | null
  readonly stale: number
  readonly evaluationErrors: number
  readonly unsetDelays: readonly UpdateDelayPlatform[]
}

function ruleRows(
  sources: ComplianceSources,
  rules: readonly ComplianceRule[],
): readonly OverviewRow[] {
  return rules.map((rule) => {
    const counts: RuleCounts | null = sources.unavailable.has(sourceOf(rule))
      ? null
      : countRule(rule.key, sources.rows, sources.index, sources.evidence)
    const fleet =
      rule.key === 'posture.os-current' && counts !== null
        ? sources.fleet
        : null
    let stale = 0
    let evaluationErrors = 0
    if (rule.key.startsWith('posture.') && counts !== null) {
      for (const row of sources.rows) {
        const state = postureStateOf(
          rule.key.slice('posture.'.length),
          row,
          sources.index,
        )
        if (state === 'stale') stale++
        if (state === 'evaluation-error') evaluationErrors++
      }
    }
    const source = sourceOf(rule)
    const sourceTime =
      source === 'posture'
        ? sources.fleet?.asOf
        : source === 'declaration-drift'
          ? sources.driftReadAt
          : source === 'conformance'
            ? sources.conformanceTimes?.get(
                rule.key.slice('conformance.'.length),
              )
            : null
    return {
      rule,
      ruleSet: ruleSetDefinitions.find((set) => set.id === rule.ruleSet),
      sourceTime: sourceTime ?? null,
      stale,
      evaluationErrors,
      passing: counts?.passing ?? null,
      failing: counts?.failing ?? null,
      unknown: counts?.unknown ?? null,
      unsetDelays:
        fleet === null
          ? []
          : updateDelayPlatforms.filter(
              (platform) =>
                platformDelayIsUnset(fleet, platform) &&
                fleet.policies.some(
                  (policy) =>
                    policy.platform === platform &&
                    policy.rules.some(
                      (candidate) =>
                        candidate.id === 'os-current' && !candidate.switchedOff,
                    ),
                ),
            ),
    }
  })
}

function UnsupportedPostureRules({
  rules,
}: {
  readonly rules: readonly ComplianceRule[]
}) {
  if (rules.length === 0) return null
  return (
    <section aria-labelledby="unsupported-posture-heading">
      <h3 id="unsupported-posture-heading">Not yet supported</h3>
      <p>
        BrewMDM does not collect evidence for these checks. They do not count
        towards compliance.
      </p>
      <ul>
        {rules.map((rule) => (
          <li key={rule.key}>
            {rule.label} ({rule.detail})
          </li>
        ))}
      </ul>
    </section>
  )
}

function CountLink({
  rule,
  outcome,
  value,
}: {
  readonly rule: ComplianceRule
  readonly outcome: ComplianceOutcome
  readonly value: number
}) {
  // Match the count's scope: MDM inactivity does not exclude a device here.
  return (
    <Link
      className={
        value === 0
          ? 'text-ink-muted'
          : outcome === 'failing'
            ? 'compliance-failure-count'
            : undefined
      }
      to={`${complianceDevicesHref(rule.key, outcome)}&showHidden=1`}
      aria-label={`${rule.label}: ${value} ${complianceOutcomeLabels[outcome].toLowerCase()}, open these devices`}
    >
      {value}
    </Link>
  )
}

export function RuleSetTable({
  definition,
  rows,
  findingHref,
}: {
  readonly definition?: RuleSetDefinition
  readonly rows: readonly OverviewRow[]
  readonly findingHref?: (key: string, outcome: ComplianceOutcome) => string
}) {
  return (
    <Table
      caption={
        definition
          ? `${definition.title}: devices passing, failing and unknown per rule`
          : 'Compliance findings by rule'
      }
      layout={findingHref ? 'cards' : 'scroll'}
      rowKey={(row) => row.rule.key}
      rows={rows}
      columns={[
        {
          key: 'rule',
          header: 'Rule',
          primary: true,
          render: (row) => (
            <div
              className={
                findingHref
                  ? 'flex flex-wrap items-center gap-x-2 gap-y-1'
                  : 'flex min-w-0 flex-col gap-1'
              }
            >
              {findingHref && row.ruleSet ? (
                <details>
                  <summary className="cursor-pointer">
                    <strong>{row.rule.label}</strong>
                  </summary>
                  <p className="text-ink-soft max-w-prose">
                    {row.rule.detail ?? row.ruleSet.description}
                  </p>
                </details>
              ) : (
                <>
                  <strong>{row.rule.label}</strong>
                  {row.rule.detail === null ? null : (
                    <span className="text-ink-soft">{row.rule.detail}</span>
                  )}
                </>
              )}
              {row.unsetDelays.map((platform) => (
                <Link
                  key={platform}
                  to={updateDelayHref(platform)}
                  className="text-xs"
                >
                  {platformLabel(platform)} update delay is not set
                </Link>
              ))}
            </div>
          ),
        },
        ...(findingHref
          ? [
              {
                key: 'ruleSet' as const,
                header: 'Rule set',
                render: (row: OverviewRow) => (
                  <span className="text-ink-soft text-xs md:whitespace-nowrap">
                    {row.ruleSet?.title}
                  </span>
                ),
              },
            ]
          : []),
        ...complianceOutcomes.map((outcome) => ({
          key: outcome,
          header: complianceOutcomeLabels[outcome],
          render: (row: OverviewRow) =>
            row[outcome] === null ? (
              <span className="text-ink-muted">Unavailable</span>
            ) : (
              <>
                <CountLink
                  rule={row.rule}
                  outcome={outcome}
                  value={row[outcome]}
                />
                {findingHref && row[outcome] > 0 && outcome !== 'passing' ? (
                  <Link
                    className="ml-2"
                    to={findingHref(row.rule.key, outcome)}
                    aria-label={`Inspect ${outcome} devices for ${row.rule.label}`}
                  >
                    Inspect
                  </Link>
                ) : null}
              </>
            ),
        })),
        ...(findingHref
          ? [
              {
                key: 'sourceTime' as const,
                header: 'Evidence',
                render: (row: OverviewRow) => <FindingEvidence row={row} />,
              },
            ]
          : []),
      ]}
    />
  )
}

function FindingEvidence({ row }: { readonly row: OverviewRow }) {
  if (row.passing === null || row.failing === null || row.unknown === null)
    return <span>Source unavailable</span>
  if (row.passing + row.failing + row.unknown === 0)
    return <span>No device results</span>
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
      {row.failing > 0 ? <span>{row.failing} failed</span> : null}
      {row.stale > 0 ? <span>{row.stale} stale</span> : null}
      {row.evaluationErrors > 0 ? (
        <span>{row.evaluationErrors} evaluation failed</span>
      ) : null}
      {row.unknown > row.stale + row.evaluationErrors ? (
        <span>{row.unknown - row.stale - row.evaluationErrors} unknown</span>
      ) : null}
      {row.failing === 0 && row.unknown === 0 ? (
        <span>{row.passing} passed</span>
      ) : null}
      {row.sourceTime === null ? (
        <span className="text-ink-soft text-xs md:whitespace-nowrap">
          Source time unavailable
        </span>
      ) : (
        <span className="text-ink-soft text-xs md:whitespace-nowrap">
          {row.rule.key.startsWith('posture.')
            ? 'Evaluated '
            : row.rule.key.startsWith('conformance.')
              ? 'Latest finding '
              : 'Read '}
          <Timestamp value={{ kind: 'rfc3339', value: row.sourceTime }} />
        </span>
      )}
    </div>
  )
}

const overviewHeader = {
  eyebrow: 'Compliance',
  title: 'Compliance overview',
  description:
    'Investigate failed rules, gaps in evidence and the devices affected.',
  about:
    'Counts cover devices evaluated under each rule. Unknown includes stale evidence and evaluation errors.',
}

const ruleFilterLabels: Readonly<Record<RuleFilter, string>> = {
  all: 'All rules',
  failing: 'With failing devices',
  unknown: 'With unknown devices',
}

interface OverviewRead {
  readonly sources: ComplianceSources
  readonly readAt: string
}

async function loadOverview(): Promise<OverviewRead> {
  const sources = await loadComplianceSources()
  return { sources, readAt: new Date().toISOString() }
}

/** Compliance > Overview: every rule set, each rule with its device counts. */
export function CompliancePage() {
  const { hasCapability } = useCapabilities()
  return hasCapability('fleet.read') ? (
    <ReadableCompliancePage />
  ) : (
    <ListPage {...overviewHeader}>
      <ErrorState message="The compliance overview needs the fleet.read capability." />
    </ListPage>
  )
}

function ReadableCompliancePage() {
  const canAddDevice = consoleLinkVisible('fleet-enrollment', useCapabilities())
  const query = useConsoleQuery<OverviewRead>({
    key: 'compliance-overview',
    load: loadOverview,
    missing: 'The latest compliance overview',
  })
  const [parameters] = useSearchParams()
  const { pathname, hash } = useLocation()
  const navigate = useNavigate()
  const term = parameters.get('q') ?? ''
  const [termDraft, writeTerm] = useAddressDraft(term)
  const selected = parseComplianceSelection(parameters.get('finding'))
  const findHref = (finding: string) => {
    const next = changedParameters(parameters, {
      finding,
      ...(finding !== parameters.get('finding') ? { device: '' } : {}),
    })
    return `${pathname}${next.size === 0 ? '' : `?${next}`}${hash}`
  }
  const show = ruleFilter(parameters.get('rules'))
  const changeFilters = (
    change: Readonly<Record<string, string>>,
    options?: { readonly state: string },
  ) =>
    void navigate(
      {
        pathname,
        search: changedParameters(parameters, {
          ...change,
          finding: '',
          device: '',
        }).toString(),
        hash,
      },
      { replace: true, preventScrollReset: true, ...options },
    )
  const state = query.state
  const refreshing =
    state.status === 'ready' || state.status === 'partial'
      ? state.refreshing
      : state.status === 'loading'
  return (
    <ListPage
      {...overviewHeader}
      actions={<RefreshButton disabled={refreshing} onClick={query.reload} />}
      filters={
        selected === undefined ? (
          <FilterBar label="Compliance rule filters">
            <div className="min-w-0 md:whitespace-nowrap">
              <Field id="compliance-search" label="Search rules">
                <input
                  type="search"
                  value={termDraft}
                  onChange={(event) => {
                    const next = event.currentTarget.value
                    changeFilters({ q: next }, writeTerm(next))
                  }}
                />
              </Field>
            </div>
            <Field id="compliance-rules" label="Show rules">
              <NativeSelect
                value={show}
                onChange={(event) => {
                  const value = event.currentTarget.value
                  changeFilters({ rules: value === 'all' ? '' : value })
                }}
              >
                {Object.entries(ruleFilterLabels).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </NativeSelect>
            </Field>
          </FilterBar>
        ) : null
      }
    >
      <QueryBoundary
        state={query.state}
        subject="compliance overview"
        capability="fleet.read"
        onRetry={query.reload}
        empty={{
          when: ({ sources }) =>
            sources.rows.length === 0 && sources.notes.length === 0,
          view: (
            <EmptyState
              title="No devices to measure"
              description="Compliance appears once a device enrols and reports."
              action={
                canAddDevice ? (
                  <Link to={consoleHref('fleet-enrollment')}>Add a device</Link>
                ) : undefined
              }
            />
          ),
        }}
      >
        {({ sources, readAt }) => (
          <>
            <ComplianceOverview
              sources={sources}
              show={show}
              term={term}
              selected={selected}
              findHref={findHref}
            />
            <p className="text-ink-muted">
              Read <Timestamp value={{ kind: 'rfc3339', value: readAt }} />.
            </p>
          </>
        )}
      </QueryBoundary>
      {state.status === 'ready' && selected === undefined ? (
        <FleetTrends
          metrics={['posture']}
          read={state.data.sources.fleet?.dailyHistory}
        />
      ) : null}
    </ListPage>
  )
}

/** What a set of counts leaves out: a source that failed or was cut short. */
function SourceNotes({ notes }: { readonly notes: readonly string[] }) {
  return notes.length === 0 ? null : (
    <ul aria-label="What these counts leave out">
      {notes.map((note) => (
        <li key={note}>{note}</li>
      ))}
    </ul>
  )
}

export function ComplianceOverview({
  sources,
  show = 'all',
  term = '',
  selected,
  findHref = () => '/compliance',
}: {
  readonly sources: ComplianceSources
  readonly show?: RuleFilter
  readonly term?: string
  readonly selected?: ComplianceSelection | undefined
  readonly findHref?: (finding: string) => string
}) {
  const rules = complianceRules(sources.fleet?.policies ?? null)
  const unsupported = rules.filter(
    (rule) => rule.ruleSet === 'unsupported-posture',
  )
  const query = term.trim().toLowerCase()
  const available = ruleRows(sources, [
    ...rules.filter((rule) => rule.ruleSet !== 'unsupported-posture'),
    baselineDriftRule,
  ])
  const rows = available
    .filter(
      ({ rule, ...counts }) =>
        (show === 'all' || counts[show] !== 0) &&
        (query === '' ||
          `${rule.label} ${rule.key} ${rule.detail ?? ''}`
            .toLowerCase()
            .includes(query)),
    )
    .sort(
      (left, right) =>
        (right.failing ?? 0) - (left.failing ?? 0) ||
        (right.unknown ?? 0) - (left.unknown ?? 0),
    )
  const rule =
    selected === undefined
      ? undefined
      : available.find((row) => row.rule.key === selected.key)
  return (
    <>
      {selected !== undefined && rule !== undefined ? (
        <FindingDevices
          row={rule}
          selected={selected}
          sources={sources}
          back={findHref('')}
          returnTo={findHref(complianceSelectionParameter(selected))}
        />
      ) : selected !== undefined ? (
        <Panel>
          <Link to={findHref('')}>Back to findings</Link>
          <p role="status">
            The selected rule is no longer available in the loaded scope.
          </p>
        </Panel>
      ) : rows.length > 0 ? (
        <div className="compliance-findings">
          <RuleSetTable
            rows={rows}
            findingHref={(key, outcome) =>
              findHref(complianceSelectionParameter({ key, outcome }))
            }
          />
        </div>
      ) : (
        <EmptyState
          title={
            show === 'failing'
              ? 'No failing rules match these filters'
              : 'No rules match these filters'
          }
          description={
            show === 'failing' && sources.notes.length > 0
              ? 'Some sources could not provide complete results.'
              : undefined
          }
        />
      )}
      <p role="status">
        {sources.rows.length} {sources.rows.length === 1 ? 'device' : 'devices'}{' '}
        in the loaded scope, including devices hidden for MDM inactivity. Rules
        exclude devices where the rule is excepted, inapplicable or switched
        off.
      </p>
      <SourceNotes notes={sources.notes} />
      {selected === undefined &&
      show === 'all' &&
      query === '' &&
      unsupported.length > 0 ? (
        <details>
          <summary>Unsupported posture rules</summary>
          <UnsupportedPostureRules rules={unsupported} />
        </details>
      ) : null}
    </>
  )
}

function FindingDevices({
  row,
  selected,
  sources,
  back,
  returnTo,
}: {
  readonly row: OverviewRow
  readonly selected: ComplianceSelection
  readonly sources: ComplianceSources
  readonly back: string
  readonly returnTo: string
}) {
  const [parameters, setParameters] = useSearchParams()
  const [search, writeSearch] = useAddressDraft(parameters.get('device') ?? '')
  const needle = search.trim().toLowerCase()
  const devices =
    row[selected.outcome] === null
      ? []
      : filterByCompliance(
          sources.rows,
          selected,
          sources.index,
          sources.evidence,
        )
  const matches =
    needle === ''
      ? devices
      : devices.filter((device) =>
          [
            device.name,
            device.agent?.logicalName,
            device.mdm?.logicalName,
            device.agent?.id,
            device.enrolmentId,
            device.agent?.facts?.serialNumber,
            device.mdm?.serialNumber,
          ].some((value) => value?.toLowerCase().includes(needle)),
        )
  const byEnrolment = new Map<string, Device>()
  const byAgent = new Map<string, Device>()
  for (const device of sources.fleet?.devices ?? []) {
    if (device.enrolmentId !== '') byEnrolment.set(device.enrolmentId, device)
    // The verdict index removes ambiguous agent identities. Use the same
    // scope for evidence, including agent-only rows with no enrolment ID.
    if (
      device.deviceId !== null &&
      sources.index?.byDeviceId.has(device.deviceId)
    )
      byAgent.set(device.deviceId, device)
  }
  const ruleId = selected.key.startsWith('posture.')
    ? selected.key.slice('posture.'.length)
    : null
  const postureResult = (device: AllDevicesRow) => {
    const posture =
      device.agent !== null
        ? byAgent.get(device.agent.id)
        : device.enrolmentId === null
          ? undefined
          : byEnrolment.get(device.enrolmentId)
    return posture?.verdict.rules.find((result) => result.ruleId === ruleId)
  }
  return (
    <section aria-labelledby="finding-devices">
      <Panel>
        <Link to={back}>Back to findings</Link>
        <h2 id="finding-devices">{row.rule.label}</h2>
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Search affected devices" id="affected-devices">
            <input
              type="search"
              value={search}
              onChange={(event) => {
                const value = event.currentTarget.value
                setParameters(
                  (current) => changedParameters(current, { device: value }),
                  {
                    replace: true,
                    preventScrollReset: true,
                    ...writeSearch(value),
                  },
                )
              }}
            />
          </Field>
          {row[selected.outcome] === null ? null : (
            <p role="status">
              {complianceOutcomeLabels[selected.outcome]} devices ·{' '}
              {matches.length} of {devices.length} in the loaded result
            </p>
          )}
          <Link
            to={`${complianceDevicesHref(selected.key, selected.outcome)}&showHidden=1`}
          >
            {needle ? 'Open full result in Devices' : 'Open in Devices'}
          </Link>
        </div>
        {sources.notes.length > 0 ? (
          <p className="text-ink-soft">
            Some sources are incomplete. Check the coverage notes below.
          </p>
        ) : null}
        {row[selected.outcome] === null ? (
          <ErrorState message="The source for this rule is unavailable." />
        ) : (
          <Table
            caption={`${complianceOutcomeLabels[selected.outcome]} devices for ${row.rule.label}`}
            rowKey={(device) => device.key}
            rows={matches}
            layout="cards"
            empty={
              devices.length && needle
                ? 'No affected devices match this search.'
                : 'No devices have this result in the loaded scope.'
            }
            columns={[
              {
                key: 'name',
                header: 'Device',
                primary: true,
                render: (device) => {
                  const source = device.agent ? 'agent' : 'enrolment'
                  const id = device.agent?.id ?? device.enrolmentId
                  const fragment =
                    ruleId === null ? '' : `#${postureResultAnchor(ruleId)}`
                  return id === null ? (
                    device.name
                  ) : (
                    <Link
                      to={`${deviceRecordHref(source, id, 'compliance', { returnTo })}&compliance=${complianceSelectionParameter(selected)}${fragment}`}
                    >
                      {device.name}
                    </Link>
                  )
                },
              },
              {
                key: 'platformValue',
                header: 'Platform',
                render: (device) =>
                  device.platformValue === null
                    ? 'Unknown'
                    : deviceListPlatformLabels[device.platformValue],
              },
              {
                key: 'lastSeenValue',
                header: 'Last contact',
                render: (device) =>
                  device.lastSeenValue === null ? (
                    'No contact reported'
                  ) : (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: device.lastSeenValue }}
                    />
                  ),
              },
              {
                key: 'complianceValue',
                header: 'Rule evidence',
                render: (device) => {
                  const result = postureResult(device)
                  const latest = result?.evidence.reduce<string | null>(
                    (time, item) =>
                      time === null ||
                      Date.parse(item.observedAt) > Date.parse(time)
                        ? item.observedAt
                        : time,
                    null,
                  )
                  const label =
                    result?.state === 'stale'
                      ? 'Stale'
                      : result?.state === 'evaluation-error'
                        ? 'Evaluation failed'
                        : complianceOutcomeLabels[selected.outcome]
                  return (
                    <>
                      {label}
                      {latest ? (
                        <>
                          {' '}
                          ·{' '}
                          <Timestamp
                            value={{ kind: 'rfc3339', value: latest }}
                          />
                        </>
                      ) : null}
                      <div className="text-ink-soft">
                        {result && sources.fleet ? (
                          <>
                            {ruleReasonText(
                              result.ruleId,
                              result.reason,
                              sources.fleet,
                            )}
                            {osVersionBoundsText(result)
                              ? ' ' + osVersionBoundsText(result) + '.'
                              : null}
                            {result.evidence.map((item, index) => (
                              <div key={index}>
                                {evidenceText(item, result.state)}
                              </div>
                            ))}
                          </>
                        ) : (
                          findingReason(selected, device, sources)
                        )}
                      </div>
                    </>
                  )
                },
              },
            ]}
          />
        )}
      </Panel>
    </section>
  )
}

function findingReason(
  selected: ComplianceSelection,
  device: AllDevicesRow,
  sources: ComplianceSources,
) {
  if (selected.key === 'policy-deviations')
    return selected.outcome === 'failing'
      ? 'Homebrew state differs from policy. Open the device for its compliance history.'
      : 'No Homebrew deviation in the loaded result.'
  if (selected.key === baselineDriftRule.key) {
    if (selected.outcome === 'unknown')
      return 'No usable declaration report or confirmed enrolment link.'
    return selected.outcome === 'failing'
      ? 'Reported declarations differ from the assigned baseline.'
      : 'Reported declarations match the assigned baseline.'
  }
  if (selected.key.startsWith('conformance.') && device.agent) {
    if (!sources.evidence.assessed?.has(device.agent.id))
      return 'No current Homebrew inventory.'
    if (selected.outcome === 'unknown')
      return sources.evidence.conformanceTruncated
        ? 'The conformance read was incomplete or the finding was inconclusive.'
        : 'The inventory does not establish a result.'
    return selected.outcome === 'failing'
      ? 'The current inventory contains a forbidden item.'
      : 'No forbidden item found in the current inventory.'
  }
  return 'No rule evidence available.'
}

function baselineDefinition(): RuleSetDefinition {
  return ruleSetDefinitions.find((candidate) => candidate.id === 'baseline')!
}

/** The baseline controls with the notes on what their counts leave out. */
export function BaselineControlRows({
  sources,
  search = '',
}: {
  readonly sources: ComplianceSources
  readonly search?: string
}) {
  const rules = postureRules(
    sources.fleet?.policies.filter((policy) => policy.platform === 'macos') ??
      [],
  )
  const controls = rules.filter((rule) => rule.ruleSet === 'baseline')
  const term = search.trim().toLowerCase()
  const shown = controls.filter(
    (rule) =>
      rule.label.toLowerCase().includes(term) || rule.key.includes(term),
  )
  return (
    <>
      {controls.length === 0 ? (
        <p className="text-ink-muted">
          No supported baseline controls are listed by the posture policy.
        </p>
      ) : shown.length === 0 ? (
        <p className="text-ink-muted" role="status">
          No baseline controls match your search.
        </p>
      ) : (
        <RuleSetTable
          definition={baselineDefinition()}
          rows={ruleRows(sources, shown)}
        />
      )}
      {sources.notes.length > 0 ? (
        <details>
          <summary>Control counts have limited coverage</summary>
          <SourceNotes notes={sources.notes} />
        </details>
      ) : null}
      <UnsupportedPostureRules
        rules={rules.filter((rule) => rule.ruleSet === 'unsupported-posture')}
      />
    </>
  )
}

/**
 * The macOS baseline as a rule set: one row per baseline control with the Macs
 * passing, failing or not yet reporting. The publication forms stay below it.
 */
export function BaselineControlsPanel({ search }: { readonly search: string }) {
  const { hasCapability } = useCapabilities()
  const mayRead = hasCapability('fleet.read')
  const [sources, setSources] = useState<ComplianceSources | null>(null)
  const [failed, setFailed] = useState(false)
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    if (!mayRead) return
    let current = true
    void loadComplianceSources(undefined, { posturePolicyOnly: true }).then(
      (value) => {
        if (current) setSources(value)
      },
      () => {
        if (current) setFailed(true)
      },
    )
    return () => {
      current = false
    }
  }, [mayRead, attempt])
  const retry = () => {
    setSources(null)
    setFailed(false)
    setAttempt((count) => count + 1)
  }
  return (
    <section aria-labelledby="baseline-controls-heading">
      <h2 className="sr-only" id="baseline-controls-heading">
        Baseline controls
      </h2>
      {!mayRead ? (
        <p className="text-ink-muted">
          Baseline control counts need the fleet.read capability.
        </p>
      ) : failed || (sources !== null && sources.fleet === null) ? (
        <ErrorState
          message="Baseline control counts could not be loaded."
          action={
            <Button variant="outline" size="sm" onClick={retry}>
              Try again
            </Button>
          }
        />
      ) : sources === null ? (
        <Skeleton label="Loading baseline controls" />
      ) : (
        <BaselineControlRows sources={sources} search={search} />
      )}
    </section>
  )
}
