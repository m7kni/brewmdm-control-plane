import { useEffect, useMemo, useState } from 'react'
import { Navigate } from 'react-router'
import {
  Button,
  EmptyState,
  ErrorState,
  IdentifierCopy,
  Panel,
  Skeleton,
  Table,
  Timestamp,
} from '../../components'
import {
  createEffectivePolicyApi,
  type EffectivePolicyExplanation,
  type EffectivePolicyTapTrust,
  type TapTrustRefusal,
  type TapTrustUnsupportedReason,
} from './effective-policy-api'

export function EffectivePolicyPage({
  deviceId,
}: {
  readonly deviceId: string
}) {
  return (
    <Navigate
      replace
      to={`/devices/${encodeURIComponent(deviceId)}?tab=configuration#effective-policy`}
    />
  )
}

export function EffectivePolicySection({
  deviceId,
  linux,
}: {
  readonly deviceId: string
  readonly linux: boolean
}) {
  return (
    <EffectivePolicyForDevice
      key={deviceId}
      deviceId={deviceId}
      linux={linux}
    />
  )
}

function EffectivePolicyForDevice({
  deviceId,
  linux,
}: {
  readonly deviceId: string
  readonly linux: boolean
}) {
  const api = useMemo(() => createEffectivePolicyApi(), [])
  const [explanation, setExplanation] =
    useState<EffectivePolicyExplanation | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    let active = true
    void api
      .explain(deviceId)
      .then((value) => {
        if (active) setExplanation(value)
      })
      .catch(() => {
        if (active) setFailure('Effective policy could not be loaded.')
      })
    return () => {
      active = false
    }
  }, [api, deviceId, attempt])
  return (
    <section
      className="flex min-w-0 flex-col gap-3"
      aria-labelledby="effective-policy-heading"
    >
      <header>
        <h2
          id="effective-policy-heading"
          className="m-0 text-base font-semibold"
        >
          Effective policy
        </h2>
        <p>Values from the signed policy baseline selected for this device.</p>
      </header>
      {explanation === null && failure === null ? (
        <Skeleton label="Loading effective policy" />
      ) : null}
      {failure !== null ? (
        <ErrorState
          message={failure}
          action={
            <Button
              onClick={() => {
                setFailure(null)
                setAttempt((value) => value + 1)
              }}
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {explanation !== null ? (
        <>
          <Panel>
            <EffectivePolicySummary explanation={explanation} />
            <p>
              {explanation.lastAcknowledgedAt === null ? (
                'This shown revision has not been acknowledged.'
              ) : (
                <>
                  Last acknowledged{' '}
                  <Timestamp
                    value={{
                      kind: 'rfc3339',
                      value: explanation.lastAcknowledgedAt,
                    }}
                  />
                  .
                </>
              )}
            </p>
            <p>
              {explanation.source.brewfiles.length === 0
                ? 'No Brewfile contributed to this baseline.'
                : `Contributing Brewfiles: ${explanation.source.brewfiles.map((brewfile) => brewfile.name).join(', ')}.`}
            </p>
          </Panel>
          {linux ? (
            <p>
              Linux agents do not receive managed tap trust because it requires
              a linked Apple enrolment.
            </p>
          ) : (
            <TapTrustPanel trust={explanation.tapTrust} />
          )}
          <OmittedPolicyPanel omitted={explanation.omitted} />
          {explanation.entries.length === 0 ? (
            <EmptyState
              title="No policy entries"
              description="The selected signed baseline has no applicable entries."
            />
          ) : (
            <Panel>
              <Table
                caption="Effective policy entries"
                columns={[
                  {
                    key: 'path',
                    header: 'Entry',
                    render: (entry) => entry.path,
                  },
                  {
                    key: 'value',
                    header: 'Value',
                    render: (entry) => JSON.stringify(entry.value),
                  },
                  {
                    key: 'source',
                    header: 'Source',
                    render: (entry) =>
                      formatEffectivePolicySource(entry.source, entry.path),
                  },
                ]}
                rows={explanation.entries}
                rowKey={(entry) => entry.path}
              />
            </Panel>
          )}
        </>
      ) : null}
    </section>
  )
}

export function OmittedPolicyPanel({
  omitted,
}: {
  readonly omitted: EffectivePolicyExplanation['omitted']
}) {
  if (omitted.length === 0) return null
  return (
    <Panel>
      <h3 className="m-0 text-sm font-semibold">
        Not available on this platform
      </h3>
      <p>
        Casks and Mac-only settings are not sent to a Linux device. Formulae,
        version locks, ceilings and Homebrew settings are.
      </p>
      <Table
        caption="Policy entries this device does not receive"
        columns={[
          { key: 'path', header: 'Entry', render: (entry) => entry.path },
          {
            key: 'value',
            header: 'Value',
            render: (entry) => JSON.stringify(entry.value),
          },
        ]}
        rows={omitted}
        rowKey={(entry) => entry.path}
      />
    </Panel>
  )
}

export function EffectivePolicySummary({
  explanation,
}: {
  readonly explanation: EffectivePolicyExplanation
}) {
  const source = explanation.source
  return (
    <>
      <p>
        Effective revision {explanation.effectiveRevision ?? 'not delivered'}{' '}
        for this device.
      </p>
      <p>
        Selected baseline revision {explanation.baselineRevision}. Source:{' '}
        {source.selector === 'fleet'
          ? 'Fleet baseline'
          : source.selector === 'device'
            ? 'Device-scoped activation'
            : 'Group-scoped activation'}
        {source.group === null ? null : (
          <>
            {' '}
            <IdentifierCopy value={source.group.id} label="group ID" /> (
            {source.group.name})
          </>
        )}
        .
      </p>
      <p>
        Allowed taps are admission only. Allowing a tap does not grant trust.
      </p>
    </>
  )
}

const refusalText: Record<TapTrustRefusal, string> = {
  'remote-absent':
    'No remote is known for this tap. Give it one in the policy or the Brewfile. If the fleet policy names a remote for it, use the same one, because a different remote is refused.',
  'remote-unreadable':
    'A Brewfile line for this tap has options that BrewMDM cannot read. Write the remote as a plain quoted address.',
  'remote-not-public': 'The remote is not a public HTTPS address.',
  'remote-conflict': 'The policy and Brewfiles name different remotes.',
  'limit-reached': 'The policy already carries as many trusted taps as it can.',
}

const unsupportedText: Record<TapTrustUnsupportedReason, string> = {
  'agent-not-ready':
    'Its pairing with its management enrolment is in place. It needs a current agent that has signed in since.',
  'mac-not-proven':
    'BrewMDM cannot prove which enrolled Mac its agent runs on, because the agent did not come from automatic agent rollout and no Owner confirmed the match. Enrol the agent again in one of those ways.',
  'pairing-withdrawn':
    'An Owner withdrew the match with its management enrolment. Approve a new claim with a confirmed match to restore it.',
  'token-contested':
    'Two agents used the enrolment token that was sent to this Mac, so BrewMDM cannot tell which one is the Mac. Check both, then enrol the agent again.',
  'enrolment-changed':
    'The management enrolment its agent was paired with has ended or been replaced. Enrol the agent again.',
  'link-not-verified':
    'Its agent is not linked to its management enrolment. The serial number, model and macOS version that both report must match, and an Owner must not have removed the link.',
}

export function TapTrustPanel({
  trust,
}: {
  readonly trust: EffectivePolicyTapTrust
}) {
  const applied = trust.report?.appliedTaps ?? null
  return (
    <Panel>
      <h3 className="m-0 text-sm font-semibold">Trusted taps</h3>
      <p>
        Homebrew on this device trusts these taps without asking the user. A tap
        removed from the policy loses its trust at the next policy update.
      </p>
      <TapTrustStatus trust={trust} />
      {trust.taps.length === 0 ? (
        <p>The selected policy trusts no taps.</p>
      ) : (
        <Table
          caption="Trusted taps"
          columns={[
            {
              key: 'identity',
              header: 'Tap',
              primary: true,
              render: (tap) => tap.identity,
            },
            { key: 'remote', header: 'Remote', render: (tap) => tap.remote },
            { key: 'sources', header: 'Source', render: formatTapTrustSource },
            {
              key: 'onDevice',
              header: 'On this device',
              render: (tap) => tap.onDevice,
            },
          ]}
          rows={trust.taps.map((tap) => ({
            ...tap,
            onDevice:
              applied === null
                ? 'Not reported'
                : applied.includes(tap.identity)
                  ? 'Trusted'
                  : 'Not trusted',
          }))}
          rowKey={(tap) => tap.identity}
        />
      )}
      {trust.refused.length === 0 ? null : (
        <Table
          caption="Allowed taps that are not trusted"
          columns={[
            {
              key: 'identity',
              header: 'Tap',
              primary: true,
              render: (tap) => tap.identity,
            },
            {
              key: 'reason',
              header: 'Why it is not trusted',
              render: (tap) => refusalText[tap.reason],
            },
          ]}
          rows={trust.refused}
          rowKey={(tap) => tap.identity}
        />
      )}
    </Panel>
  )
}

function TapTrustStatus({
  trust,
}: {
  readonly trust: EffectivePolicyTapTrust
}) {
  if (trust.unsupportedReason !== null)
    return (
      <p>
        This device gets no trusted taps.{' '}
        {unsupportedText[trust.unsupportedReason]}
      </p>
    )
  if (!trust.delivered)
    return (
      <p>
        The device has not fetched this set yet. It applies the set after its
        next policy fetch.
      </p>
    )
  return (
    <p>
      {trust.report === null ? (
        'The device has not reported its trusted taps for this policy.'
      ) : (
        <>
          {trust.report.state === 'verified'
            ? 'The device last checked its trusted taps'
            : 'The device could not read its trusted taps'}{' '}
          <Timestamp
            value={{ kind: 'rfc3339', value: trust.report.observedAt }}
          />
          .
        </>
      )}
    </p>
  )
}

export function formatTapTrustSource(
  tap: EffectivePolicyTapTrust['taps'][number],
): string {
  return tap.sources
    .map((source) =>
      source === 'allowed-policy'
        ? 'Policy'
        : `Brewfile: ${tap.brewfiles.map((brewfile) => brewfile.name).join(', ')}`,
    )
    .join(' · ')
}

export function formatEffectivePolicySource(
  source: EffectivePolicyExplanation['source'],
  path?: string,
): string {
  let label = `Revision ${source.policyRevision} · ${source.selector}`
  if (source.group !== null)
    label += ` · Group ${source.group.name} (${source.group.id})`
  if (path !== undefined && /^allowedTaps\[[0-9]+\]$/u.test(path))
    return `${label} · Admission only; per-tap source not reported`
  if (source.brewfiles.length > 0)
    label += ` · Brewfiles: ${source.brewfiles.map((brewfile) => `${brewfile.name} (${brewfile.id})`).join(', ')}`
  return label
}
