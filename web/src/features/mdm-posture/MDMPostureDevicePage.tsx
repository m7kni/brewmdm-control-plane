import { localTimestamp } from '../../lib/timestamps'
import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { Link, useLocation } from 'react-router'
import { useCapabilities, useCapability } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ErrorState,
  FactList,
  Field,
  Panel,
  Skeleton,
  Timestamp,
} from '../../components'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import {
  ConsoleAPIError,
  consoleAPIErrorIsPermission,
  consoleAPIErrorMessage,
  consoleAPIErrorRetryable,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import {
  declarationFocusPrefix,
  isDeclarationFocusKey,
} from '../../lib/ddm-declaration-evidence'
import { sourceLabel } from '../compliance-check-policies/check-policy-model'
import {
  complianceSelectionLabel,
  postureRules,
  parseComplianceSelection,
} from '../compliance/compliance-model'
import * as api from './posture-api'
import {
  deviceExceptionsAnchor,
  evidenceText,
  osVersionBoundsText,
  exceptionScopeText,
  groupExceptionsAnchor,
  platformDelayIsUnset,
  platformLabel,
  posturePath,
  postureResultAnchor,
  postureRuleAnchor,
  policyRuleLabel,
  ruleLabel,
  ruleReasonText,
  ruleStateLabels,
  stateTones,
  updateDelayHref,
  updateDelayPlatform,
  verdictLabel,
  verdictReasonText,
  verdictTone,
} from './presentation'

const remediationStatusBadge: Readonly<
  Record<
    api.RemediationStatus,
    {
      readonly label: string
      readonly tone: 'danger' | 'warn' | 'info' | 'neutral'
    }
  >
> = {
  exhausted: { label: 'Retries exhausted', tone: 'danger' },
  retrying: { label: 'Retry pending', tone: 'warn' },
  pending: { label: 'Queued', tone: 'info' },
  expired: { label: 'Request expired', tone: 'warn' },
  answered: { label: 'Ran, waiting for check', tone: 'neutral' },
}

export function remediationStatusInfo(status: api.RemediationStatus) {
  return remediationStatusBadge[status]
}

const evidenceChannels: Readonly<Record<api.Source, string>> = {
  'mdm-security-info': 'MDM channel',
  'ddm-status': 'MDM channel',
  'mdm-os-observation': 'MDM channel',
  'mdm-installed-applications': 'MDM channel',
  'agent-check-in': 'Agent channel',
  'agent-policy-application': 'Agent channel',
  'advisory-findings': 'Server evaluation',
  'homebrew-inventory': 'Agent channel',
  'mdm-device-information': 'MDM channel',
  'agent-device-facts': 'Agent channel',
  'agent-custom-attribute': 'Agent channel',
}

/** Show the reported reason and evidence without mistaking a setting for an observation. */
export function RuleEvidenceDetails({
  device,
  rule,
  bounds,
  fleet,
  deviceExceptionHref,
  onFollow,
}: {
  readonly device: api.Device
  readonly rule: api.RuleResult
  readonly bounds: api.Bounds
  readonly fleet?: api.Fleet
  readonly deviceExceptionHref: string
  readonly onFollow?: () => void
}) {
  const capabilities = useCapabilities()
  const canOpenPosture = consoleLinkVisible('mdm-posture', capabilities)
  const mayReadUpdateCatalogue = consoleLinkVisible(
    'mdm-update-latest',
    capabilities,
  )
  const platform = updateDelayPlatform(device.platform)
  const osBounds = osVersionBoundsText(rule)
  const needsOSReference =
    rule.ruleId === 'os-current' && rule.reason === 'reference-missing'
  const delayUnset =
    needsOSReference &&
    platform !== null &&
    fleet !== undefined &&
    platformDelayIsUnset(fleet, platform)
  const exception = rule.exception
  const cohort = exception?.scope === 'cohort'
  const group = !cohort
    ? undefined
    : fleet?.cohortExceptions.find((record) => record.id === exception.id)
  // The verdict can honour an exception outside the recent history table.
  const groupAnchor =
    group === undefined
      ? groupExceptionsAnchor
      : `${groupExceptionsAnchor}-${group.id}`
  const exceptionLabel =
    exception === null
      ? null
      : group === undefined
        ? exceptionScopeText(exception)
        : `Device group exception (${group.groupName})`
  return (
    <>
      {delayUnset
        ? `Unconfigured: No update delay is set for ${platformLabel(device.platform)}. OS currency cannot be assessed.`
        : ruleReasonText(rule.ruleId, rule.reason, bounds)}{' '}
      {fleet === undefined
        ? `${rule.state === 'unsupported' ? 'Listed' : 'Required'} by ${sourceLabel(rule.sources, device.verdict.appliedPolicies)}.`
        : `${platformLabel(device.platform)} posture policy, version ${device.verdict.policyVersion}.`}
      {rule.graceEndsAt === undefined ? null : (
        <>
          {' '}
          Grace ends{' '}
          <Timestamp
            preserveWireTime
            value={{ kind: 'rfc3339', value: rule.graceEndsAt }}
          />
          .
        </>
      )}
      {osBounds === null ? null : <> {osBounds}.</>}
      {rule.catalogueMinimumOSVersion === undefined ? null : (
        <>
          {' '}
          Catalogue minimum OS {rule.catalogueMinimumOSVersion} also applies.
        </>
      )}
      {needsOSReference ? (
        <>
          {canOpenPosture &&
          platform !== null &&
          (delayUnset || fleet === undefined) ? (
            <>
              {' '}
              <Link to={updateDelayHref(platform)} onClick={onFollow}>
                {delayUnset ? 'Open' : 'Check'} {platformLabel(platform)} update
                delay
              </Link>
              .
            </>
          ) : null}
          {!delayUnset && mayReadUpdateCatalogue ? (
            <>
              {' '}
              <Link to={consoleHref('mdm-update-latest')} onClick={onFollow}>
                Check the update catalogue
              </Link>
              .
            </>
          ) : null}
        </>
      ) : null}
      {exception !== null ? (
        <>
          {' '}
          {!cohort || canOpenPosture ? (
            <Link
              to={
                cohort ? `${posturePath}#${groupAnchor}` : deviceExceptionHref
              }
              onClick={onFollow}
            >
              {exceptionLabel}
            </Link>
          ) : (
            exceptionLabel
          )}{' '}
          expires{' '}
          <Timestamp value={{ kind: 'rfc3339', value: exception.expiresAt }} />.
        </>
      ) : null}
      {exception === null && !needsOSReference && canOpenPosture ? (
        <>
          {' '}
          <Link
            to={`${posturePath}#${postureRuleAnchor(device.verdict.policyId, rule.ruleId)}`}
            onClick={onFollow}
          >
            Open posture rule
          </Link>
          .
        </>
      ) : null}
      {rule.evidence.length > 0 ? (
        <ul>
          {rule.evidence.map((item) => (
            <li key={`${item.source}-${item.observedAt}`}>
              {evidenceText(item, rule.state)} · {evidenceChannels[item.source]}{' '}
              ·{' '}
              <Timestamp
                preserveWireTime
                value={{ kind: 'rfc3339', value: item.observedAt }}
              />
            </li>
          ))}
        </ul>
      ) : rule.state === 'unknown' || rule.state === 'evaluation-error' ? (
        <p>Observation unavailable. No result was confirmed.</p>
      ) : null}
    </>
  )
}

// The device-record tab keeps the verdict's policy scope and reported state.
export function RuleResults({
  view,
  previous = false,
}: {
  readonly view: api.DeviceView
  readonly previous?: boolean
}) {
  const { pathname, search } = useLocation()
  const selection = parseComplianceSelection(
    new URLSearchParams(search).get('compliance'),
  )
  const selected =
    selection?.key.startsWith('posture.') === true ? selection : undefined
  const ruleId = selected?.key.slice('posture.'.length)
  const rules = view.device.verdict.rules
  const result = rules.find((rule) => rule.ruleId === ruleId)
  return (
    <>
      {selected === undefined ? null : (
        <p>
          Opened from{' '}
          {complianceSelectionLabel(selected, postureRules([view.policy]))}.{' '}
          {result === undefined
            ? `This rule is not listed in the ${previous ? 'last loaded' : 'current'} device verdict.`
            : `The ${previous ? 'last loaded' : 'current'} result for ${platformLabel(view.device.platform)} is shown below.`}
        </p>
      )}
      <ul aria-label="Rule results">
        {(result === undefined
          ? rules
          : [result, ...rules.filter((rule) => rule !== result)]
        ).map((rule) => (
          <li key={rule.ruleId} id={postureResultAnchor(rule.ruleId)}>
            <strong>
              {rule.minimumOSVersion === undefined
                ? policyRuleLabel(view.policy, rule.ruleId)
                : 'OS version'}
            </strong>{' '}
            <Badge tone={stateTones[rule.state]}>
              {ruleStateLabels[rule.state]}
            </Badge>{' '}
            <RuleEvidenceDetails
              device={view.device}
              rule={rule}
              bounds={view}
              deviceExceptionHref={`${pathname}${search}#${deviceExceptionsAnchor}`}
            />
          </li>
        ))}
      </ul>
    </>
  )
}

type Notice = { readonly tone: 'info' | 'error'; readonly text: string }

function failureText(error: unknown): string {
  return error instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(error)
    : 'the request failed.'
}

// latestExpiryDate is the last calendar day (UTC) an exception granted now may
// end on, so the date picker cannot offer a day the server would refuse.
export function latestExpiryDate(now: Date, maximumSeconds: number): string {
  const latest = new Date(now.getTime() + maximumSeconds * 1000)
  const endOfDay = new Date(
    Date.UTC(
      latest.getUTCFullYear(),
      latest.getUTCMonth(),
      latest.getUTCDate(),
      23,
      59,
      59,
    ),
  )
  if (endOfDay.getTime() > latest.getTime())
    endOfDay.setUTCDate(endOfDay.getUTCDate() - 1)
  return endOfDay.toISOString().slice(0, 10)
}

export function DevicePostureSection({
  lookupId,
  nativeRecord = false,
}: {
  readonly lookupId: string
  readonly nativeRecord?: boolean
}) {
  const { sessionIdentity, hasCapability } = useCapabilities()
  const [scope, setScope] = useState({ identity: sessionIdentity, key: 0 })
  if (scope.identity !== sessionIdentity) {
    setScope({ identity: sessionIdentity, key: scope.key + 1 })
  }
  if (!hasCapability('fleet.read')) return null
  // Dispose of the old read and any action state before showing another scope.
  return (
    <DevicePostureRead
      key={`${scope.key}:${lookupId}`}
      lookupId={lookupId}
      nativeRecord={nativeRecord}
      mayGrant={hasCapability('identity.manage')}
    />
  )
}

function DevicePostureRead({
  lookupId,
  nativeRecord,
  mayGrant,
}: {
  readonly lookupId: string
  readonly nativeRecord: boolean
  readonly mayGrant: boolean
}) {
  const location = useLocation()
  const section = useRef<HTMLElement>(null)
  const missingObservation = useRef<HTMLDivElement>(null)
  const active = useRef(false)
  const canOpenPosture = consoleLinkVisible('mdm-posture', useCapabilities())
  const mayRunScripts = useCapability('scripts.run')
  const [view, setView] = useState<api.DeviceView | null>(null)
  const [read, setRead] = useState<'loading' | 'ready' | 'failed' | 'denied'>(
    'loading',
  )
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<Notice | null>(null)
  const [ruleId, setRuleId] = useState('')
  const [expiryDate, setExpiryDate] = useState('')
  const fragment = location.hash.slice(1)
  const candidateKey = fragment.startsWith(declarationFocusPrefix)
    ? fragment.slice(declarationFocusPrefix.length)
    : null
  // Linked Macs also render an agent posture panel. Only the enrolment read
  // can attest to an enrolment's declaration observation.
  const focusKey =
    nativeRecord && isDeclarationFocusKey(candidateKey) ? candidateKey : null
  const evidence =
    read === 'ready' && view?.device.enrolmentId === lookupId
      ? view.invalidDeclaration
      : undefined
  const focusedEvidence =
    focusKey !== null && evidence?.focusKey === focusKey ? evidence : undefined
  const commandLineTools = read === 'ready' ? view?.commandLineTools : undefined

  useEffect(() => {
    const id = location.hash.slice(1)
    if (id === 'device-posture' || id === 'posture-device-heading') {
      section.current?.scrollIntoView()
    } else if (
      id.startsWith('posture-result-') ||
      id === deviceExceptionsAnchor ||
      (focusKey !== null && read === 'ready')
    ) {
      const target = document.getElementById(id) ?? missingObservation.current
      target?.scrollIntoView()
    }
  }, [location.hash, view, focusKey, read])

  const load = useCallback(async () => {
    if (!active.current) return
    setRead('loading')
    try {
      const next = await api.loadDevice(lookupId)
      if (!active.current) return
      setView(next)
      setRead('ready')
    } catch (error) {
      if (!active.current) return
      const failure = toConsoleAPIError(error)
      const denied = failure !== null && consoleAPIErrorIsPermission(failure)
      const status =
        failure?.cause.kind === 'http-status' ? failure.cause.status : null
      // A transient failure may leave the old observation visible. A refusal
      // or missing device must not be masked by a previously authorised read.
      if (
        failure === null ||
        !consoleAPIErrorRetryable(failure) ||
        status === 404 ||
        status === 410
      ) {
        setView(null)
        setNotice(null)
        setRuleId('')
        setExpiryDate('')
      }
      setRead(denied ? 'denied' : 'failed')
    }
  }, [lookupId])
  useEffect(() => {
    active.current = true
    const frame = window.requestAnimationFrame(() => void load())
    return () => {
      active.current = false
      window.cancelAnimationFrame(frame)
    }
  }, [load])

  const actionsDisabled = busy || read !== 'ready'

  async function grant(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (
      !mayGrant ||
      actionsDisabled ||
      view === null ||
      view.device.enrolmentId === ''
    )
      return
    const expiresAt = api.expiryFor(expiryDate)
    if (ruleId === '' || expiresAt === null) {
      setNotice({ tone: 'error', text: 'Choose a rule and an expiry date.' })
      return
    }
    setBusy(true)
    setNotice(null)
    try {
      const record = await api.grantException(
        view.device.enrolmentId,
        ruleId,
        expiresAt,
      )
      setNotice({
        tone: 'info',
        text: `Exception granted for ${policyRuleLabel(view?.policy, record.ruleId)} until ${localTimestamp(record.expiresAt)}.`,
      })
      setRuleId('')
      setExpiryDate('')
      await load()
    } catch (error) {
      setNotice({
        tone: 'error',
        text: `The exception was not granted: ${failureText(error)}`,
      })
    } finally {
      setBusy(false)
    }
  }

  async function revoke(exception: api.ExceptionRecord) {
    if (
      !mayGrant ||
      actionsDisabled ||
      view === null ||
      view.device.enrolmentId === ''
    )
      return
    setBusy(true)
    setNotice(null)
    try {
      await api.revokeException(view.device.enrolmentId, exception.id)
      setNotice({
        tone: 'info',
        text: `Exception for ${policyRuleLabel(view?.policy, exception.ruleId)} revoked.`,
      })
      await load()
    } catch (error) {
      setNotice({
        tone: 'error',
        text: `The exception was not revoked: ${failureText(error)}`,
      })
    } finally {
      setBusy(false)
    }
  }

  return (
    <section
      id="device-posture"
      ref={section}
      className={nativeRecord ? undefined : 'console-page'}
      aria-labelledby="posture-device-heading"
    >
      <header className={nativeRecord ? undefined : 'console-page__header'}>
        <h2 id="posture-device-heading">
          {nativeRecord ? 'Device posture' : 'Device posture detail'}
        </h2>
        <p>
          Local posture. This is not a cloud access verdict, and nothing on the
          device changes because of it.
        </p>
        {canOpenPosture ? (
          <p>
            <Link to={consoleHref('mdm-posture')}>
              {nativeRecord ? 'Fleet posture' : 'Device posture'}
            </Link>
          </p>
        ) : null}
        <Button
          variant="secondary"
          disabled={read === 'loading' || busy}
          onClick={() => void load()}
        >
          Refresh
        </Button>
      </header>
      {read === 'loading' ? (
        view === null ? (
          <Skeleton label="Loading device posture" />
        ) : (
          <p role="status">
            Refreshing posture. Showing the last successful result.
          </p>
        )
      ) : null}
      {read === 'denied' ? (
        <ErrorState message="This session is not permitted to read this device's posture." />
      ) : null}
      {read === 'failed' ? (
        <ErrorState
          message={
            view === null
              ? "This device's posture could not be loaded."
              : 'Posture refresh failed. Showing the last successful result.'
          }
          action={
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => void load()}
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {notice !== null ? (
        <p role={notice.tone === 'error' ? 'alert' : 'status'}>{notice.text}</p>
      ) : null}
      {read === 'ready' && focusKey !== null ? (
        focusedEvidence === undefined ? (
          <div ref={missingObservation} role="status">
            <p>This declaration observation is no longer available.</p>
            <p>
              The report may have changed or the issue may have cleared. Check
              the current invalid items before acting.
            </p>
          </div>
        ) : (
          <section id={fragment}>
            <h3>Declaration evidence</h3>
            <p>
              <Badge tone="danger">Invalid</Badge> {focusedEvidence.class}:{' '}
              {focusedEvidence.identifier}.
            </p>
            <p>
              MDM declaration status report ·{' '}
              <Timestamp
                preserveWireTime
                value={{ kind: 'rfc3339', value: focusedEvidence.observedAt }}
              />
            </p>
          </section>
        )
      ) : null}
      {view !== null ? (
        <>
          <Panel>
            <h3>
              <Badge tone={verdictTone(view.device.verdict)}>
                {verdictLabel(view.device.verdict)}
              </Badge>
            </h3>
            <p>{verdictReasonText(view.device.verdict, view)}</p>
            <FactList
              items={[
                ...(view.device.enrolmentId !== '' &&
                !(nativeRecord && view.device.enrolmentId === lookupId)
                  ? [
                      {
                        label: 'Device enrolment',
                        value: (
                          <Link
                            to={`/devices/enrolments/${view.device.enrolmentId}`}
                          >
                            {view.device.enrolmentId}
                          </Link>
                        ),
                      },
                    ]
                  : []),
                ...(view.device.deviceId !== null
                  ? [
                      {
                        label: 'Agent device',
                        value: (
                          <Link to={`/devices/${view.device.deviceId}`}>
                            {view.device.deviceId}
                          </Link>
                        ),
                      },
                    ]
                  : []),
                {
                  label: 'Platform',
                  value: platformLabel(view.device.platform),
                },
                {
                  label: 'Model and OS',
                  value: `${view.device.modelFamily ?? 'Unknown model'}, ${view.device.osVersion ?? 'unknown OS version'}`,
                },
                {
                  label: 'Policy',
                  value: `${view.policy.id} version ${view.device.verdict.policyVersion}`,
                },
                {
                  label: 'Check policies',
                  value:
                    view.device.verdict.appliedPolicies.length === 0
                      ? 'Platform default (every check)'
                      : view.device.verdict.appliedPolicies
                          .map(
                            (policy) =>
                              `${policy.name} (revision ${policy.revision})`,
                          )
                          .join(', '),
                },
                {
                  label: 'Last seen',
                  value:
                    view.device.verdict.lastSeenAt === null ? (
                      'Never'
                    ) : (
                      <Timestamp
                        value={{
                          kind: 'rfc3339',
                          value: view.device.verdict.lastSeenAt,
                        }}
                      />
                    ),
                },
                {
                  label: 'Evaluated',
                  value: (
                    <Timestamp
                      value={{
                        kind: 'rfc3339',
                        value: view.device.verdict.evaluatedAt,
                      }}
                    />
                  ),
                },
              ]}
            />
          </Panel>
          {commandLineTools === undefined ? null : (
            <Panel as="div">
              <section aria-labelledby="posture-command-line-tools">
                <h3 id="posture-command-line-tools">Command Line Tools</h3>
                <p>
                  {commandLineTools.state === 'not-installed' ? (
                    <Badge tone="warn">Not installed</Badge>
                  ) : (
                    <>
                      Installed
                      {commandLineTools.version === null
                        ? ' · Receipt version unavailable'
                        : ` · Receipt version ${commandLineTools.version}`}
                    </>
                  )}
                </p>
                <p>
                  Reported by the Mac agent ·{' '}
                  <Timestamp
                    preserveWireTime
                    value={{
                      kind: 'rfc3339',
                      value: commandLineTools.collectedAt,
                    }}
                  />
                </p>
              </section>
            </Panel>
          )}
          {view.remediations !== undefined && view.remediations.length > 0 ? (
            <Panel as="div">
              <section aria-labelledby="posture-remediations-heading">
                <h3 id="posture-remediations-heading">Remediation scripts</h3>
                <ul aria-label="Remediation episodes">
                  {view.remediations.map((episode) => {
                    const badge = remediationStatusBadge[episode.status]
                    return (
                      <li key={episode.episodeId}>
                        <strong>
                          {episode.policyName} (revision{' '}
                          {episode.policyRevision})
                        </strong>{' '}
                        <Badge tone={badge.tone}>{badge.label}</Badge>{' '}
                        <span>
                          Attempt {episode.attempts} of {episode.retryCap + 1}{' '}
                          (retry cap {episode.retryCap}).
                        </span>{' '}
                        {mayRunScripts ? (
                          <Link to={`/library/scripts/${episode.scriptId}`}>
                            Script revision {episode.scriptRevision}
                          </Link>
                        ) : (
                          <span>
                            Script {episode.scriptId} (revision{' '}
                            {episode.scriptRevision})
                          </span>
                        )}
                        {episode.lastOutcome !== undefined ? (
                          <span>
                            {' '}
                            · Last result: {episode.lastOutcome}
                            {episode.lastExitCode !== undefined
                              ? ` (exit code ${episode.lastExitCode})`
                              : ''}
                          </span>
                        ) : null}
                        {episode.status === 'exhausted' ? (
                          <p>
                            Retries are used up for this failure episode.
                            Remediation will not run again until the check
                            passes or the policy changes.
                          </p>
                        ) : null}
                      </li>
                    )
                  })}
                </ul>
              </section>
            </Panel>
          ) : null}
          <Panel>
            <h3>Rules</h3>
            <RuleResults view={view} previous={read !== 'ready'} />
          </Panel>
          {view.device.enrolmentId !== '' ? (
            <Panel>
              <h3 id={deviceExceptionsAnchor}>Exceptions</h3>
              {view.exceptions.length === 0 ? (
                <p>No exception has been granted on this device.</p>
              ) : (
                <ul aria-label="Exceptions">
                  {view.exceptions.map((exception) => (
                    <li key={exception.id}>
                      {policyRuleLabel(view.policy, exception.ruleId)}:{' '}
                      {exception.state === 'active'
                        ? 'active, expires'
                        : exception.state}{' '}
                      <Timestamp
                        value={{
                          kind: 'rfc3339',
                          value: exception.revokedAt ?? exception.expiresAt,
                        }}
                      />
                      {exception.state === 'expired'
                        ? '. This exception no longer sets aside the rule. Review the latest result under Rules.'
                        : ''}
                      {mayGrant && exception.state === 'active' ? (
                        <>
                          {' '}
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={actionsDisabled}
                            onClick={() => void revoke(exception)}
                          >
                            {`Revoke ${policyRuleLabel(view.policy, exception.ruleId)} exception`}
                          </Button>
                        </>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
              {mayGrant ? (
                <form onSubmit={(event) => void grant(event)}>
                  <Field
                    id="posture-exception-rule"
                    label="Rule to set aside"
                    hint="The rule still shows what the device reports while the exception lasts."
                  >
                    <NativeSelect
                      value={ruleId}
                      disabled={actionsDisabled}
                      onChange={(event) => setRuleId(event.target.value)}
                    >
                      <option value="">Choose a rule</option>
                      {view.policy.rules
                        .filter(
                          (rule) =>
                            !rule.id.startsWith('inventory-') ||
                            view.device.verdict.rules.some(
                              (result) => result.ruleId === rule.id,
                            ),
                        )
                        .map((rule) => (
                          <option key={rule.id} value={rule.id}>
                            {rule.name ?? ruleLabel(rule.id)}
                          </option>
                        ))}
                    </NativeSelect>
                  </Field>
                  <Field
                    id="posture-exception-expiry"
                    label="Expires at the end of (UTC)"
                    hint={`At most ${Math.round(view.exceptionMaximumSeconds / 86400)} days from now.`}
                  >
                    <input
                      type="date"
                      value={expiryDate}
                      disabled={actionsDisabled}
                      max={latestExpiryDate(
                        new Date(view.asOf),
                        view.exceptionMaximumSeconds,
                      )}
                      onChange={(event) => setExpiryDate(event.target.value)}
                    />
                  </Field>
                  <Button type="submit" disabled={actionsDisabled}>
                    Grant exception
                  </Button>
                </form>
              ) : (
                <p>Only an Owner or Admin can grant or revoke an exception.</p>
              )}
            </Panel>
          ) : null}
        </>
      ) : null}
    </section>
  )
}
