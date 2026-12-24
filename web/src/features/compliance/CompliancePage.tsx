import { NativeSelect } from '@m7kni/ui'
import { useEffect, useState } from 'react'
import { Link, parsePath, useSearchParams } from 'react-router'
import {
  consoleRouteForPath,
  consoleRouteVisible,
} from '../../app/route-manifest'
import { useCapabilities } from '../../auth/CapabilityContext'
import { FleetTrends } from '../dashboard/fleet-trends'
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
import { consoleHref } from '../../lib/console-links'
import { changedParameters } from '../../lib/url-parameters'
import { useConsoleQuery } from '../../lib/use-console-query'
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
  countRule,
  postureRules,
  ruleFilter,
  ruleSetDefinitions,
  type ComplianceOutcome,
  type ComplianceRule,
  type RuleCounts,
  type RuleFilter,
  type RuleSetDefinition,
  type RuleSetId,
} from './compliance-model'
import {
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
  readonly passing: number | null
  readonly failing: number | null
  readonly unknown: number | null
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
    return {
      rule,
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
}: {
  readonly definition: RuleSetDefinition
  readonly rows: readonly OverviewRow[]
}) {
  return (
    <Table
      caption={`${definition.title}: devices passing, failing and unknown per rule`}
      rowKey={(row) => row.rule.key}
      rows={rows}
      columns={[
        {
          key: 'rule',
          header: 'Rule',
          render: (row) => (
            <div className="flex min-w-0 flex-col gap-1">
              <strong>{row.rule.label}</strong>
              {row.rule.detail === null ? null : (
                <span className="text-ink-soft">{row.rule.detail}</span>
              )}
              {row.unsetDelays.map((platform) => (
                <Link key={platform} to={updateDelayHref(platform)}>
                  {platformLabel(platform)} update delay is not set
                </Link>
              ))}
            </div>
          ),
        },
        ...complianceOutcomes.map((outcome) => ({
          key: outcome,
          header: complianceOutcomeLabels[outcome],
          render: (row: OverviewRow) =>
            row[outcome] === null ? (
              <span className="text-ink-muted">Unavailable</span>
            ) : (
              <CountLink
                rule={row.rule}
                outcome={outcome}
                value={row[outcome]}
              />
            ),
        })),
      ]}
    />
  )
}

// The posture rule lists come from the posture policy, so with that read
// failed these rule sets have no rows to show at all.
const postureDerivedSets: ReadonlySet<RuleSetId> = new Set([
  'posture',
  'outdated-os',
])

function RuleSetPanel({
  definition,
  rows,
  show,
  postureUnavailable,
}: {
  readonly definition: RuleSetDefinition
  readonly rows: readonly OverviewRow[]
  readonly show: RuleFilter
  readonly postureUnavailable: boolean
}) {
  const { hasCapability, deviceGroupScoped } = useCapabilities()
  const destination = consoleRouteForPath(
    parsePath(definition.href).pathname ?? '',
  )
  // A count that could not be read may hide such devices, so its rule stays.
  const shown = rows.filter((row) => show === 'all' || row[show] !== 0)
  const headingId = `compliance-set-${definition.id}`
  return (
    <section aria-labelledby={headingId} data-rule-set={definition.id}>
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <h2 className="ui-panel__title" id={headingId}>
              {definition.title}
            </h2>
            <p>{definition.description}</p>
          </div>
          {destination &&
          consoleRouteVisible(destination, hasCapability, deviceGroupScoped) ? (
            <Link to={definition.href}>Open {definition.tabLabel}</Link>
          ) : null}
        </header>
        {rows.length === 0 ? (
          <p className="text-ink-muted">
            {postureUnavailable && postureDerivedSets.has(definition.id)
              ? 'Unavailable: device posture could not be loaded, so these rules and their counts are not shown.'
              : 'No rules are listed for this rule set.'}
          </p>
        ) : shown.length === 0 ? (
          <p className="text-ink-muted">
            No rule in this set has {show} devices.
          </p>
        ) : (
          <RuleSetTable definition={definition} rows={shown} />
        )}
      </Panel>
    </section>
  )
}

const overviewHeader = {
  eyebrow: 'Compliance',
  title: 'Compliance overview',
  description:
    'Every rule set and rule, with the devices that pass, fail or have not reported.',
  about: 'Each count opens All devices filtered to those devices.',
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
  const query = useConsoleQuery<OverviewRead>({
    key: 'compliance-overview',
    load: loadOverview,
    missing: 'The latest compliance overview',
  })
  const [parameters, setParameters] = useSearchParams()
  const show = ruleFilter(parameters.get('rules'))
  const showRules = (value: string) => {
    setParameters(
      changedParameters(parameters, { rules: value === 'all' ? '' : value }),
      { replace: true },
    )
  }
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
        <FilterBar label="Compliance rule filters">
          <Field id="compliance-rules" label="Show rules">
            <NativeSelect
              value={show}
              onChange={(event) => showRules(event.currentTarget.value)}
            >
              {Object.entries(ruleFilterLabels).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </NativeSelect>
          </Field>
        </FilterBar>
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
                <Link to={consoleHref('fleet-enrollment')}>Add a device</Link>
              }
            />
          ),
        }}
      >
        {({ sources, readAt }) => (
          <>
            <ComplianceOverview sources={sources} show={show} />
            <p className="text-ink-muted">
              Read <Timestamp value={{ kind: 'rfc3339', value: readAt }} />.
            </p>
          </>
        )}
      </QueryBoundary>
      {state.status === 'ready' ? (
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
}: {
  readonly sources: ComplianceSources
  readonly show?: RuleFilter
}) {
  const rules = complianceRules(sources.fleet?.policies ?? null)
  const unsupported = rules.filter(
    (rule) => rule.ruleSet === 'unsupported-posture',
  )
  const rows = ruleRows(sources, [
    ...rules.filter(
      (rule) =>
        rule.ruleSet !== 'baseline' && rule.ruleSet !== 'unsupported-posture',
    ),
    baselineDriftRule,
  ])
  return (
    <>
      <p role="status">
        Counted over {sources.rows.length}{' '}
        {sources.rows.length === 1 ? 'device' : 'devices'}. Counts include
        devices hidden from the Devices list for MDM inactivity when covered by
        the rule. A rule that is excepted, not applicable or switched off for a
        device leaves that device out. Unknown may mean missing or stale
        evidence, a missing reference or an evaluation error. An unset update
        delay is a configuration value, not a device report.
      </p>
      <SourceNotes notes={sources.notes} />
      {ruleSetDefinitions.map((definition) => (
        <RuleSetPanel
          key={definition.id}
          definition={definition}
          rows={rows.filter((row) => row.rule.ruleSet === definition.id)}
          show={show}
          postureUnavailable={sources.unavailable.has('posture')}
        />
      ))}
      {show === 'all' && unsupported.length > 0 ? (
        <Panel>
          <UnsupportedPostureRules rules={unsupported} />
        </Panel>
      ) : null}
    </>
  )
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
      {sources.notes.length > 0 ? (
        <details>
          <summary>Control counts have limited coverage</summary>
          <SourceNotes notes={sources.notes} />
        </details>
      ) : null}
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
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <h2 className="ui-panel__title" id="baseline-controls-heading">
              Baseline controls
            </h2>
          </div>
        </header>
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
      </Panel>
    </section>
  )
}
