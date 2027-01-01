import { Timestamp } from '../../components/timestamp'
import { useState } from 'react'
import { Input, NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { Button, Field, Panel, Table } from '../../components'
import { readCSRFCookie } from '../../lib/session-elevation'
import { GitPlanLink } from './GitPlanLink'
import { MemberChanges, validMembers, type Members } from './GitPlan'

type Source = {
  repository: string
  ref: string
  environment: 'preprod' | 'prod'
  layout?: 'portable'
}
type Intent = { state: string; path: string; digest: string }
type Group = { key: string; preprod: Intent; prod: Intent; action: string }
const resourceKinds = [
  'DynamicGroup',
  'StaticGroup',
  'ADEDefinition',
  'ProfileAssignment',
  'Setting',
  'PlatformDefault',
] as const
type Resource = Group & {
  kind: (typeof resourceKinds)[number]
  members?: Members
}
type Observation = Omit<Source, 'layout'> & {
  commit: string
  observedAt: string
}
type Comparison = Observation &
  (
    | {
        layout?: undefined
        bundleDigest: string
        observedStateDigest: string
        groups: Group[]
      }
    | { layout: 'portable'; resources: Resource[] }
  )
type View = { result?: Comparison; error?: string }

function validIntent(value: Intent) {
  return (
    value &&
    typeof value.path === 'string' &&
    typeof value.digest === 'string' &&
    (value.state === 'unmanaged'
      ? !value.path && !value.digest
      : (value.state === 'present' || value.state === 'absent') &&
        !!value.path &&
        !!value.digest)
  )
}

function validRow(row: Group) {
  return (
    row &&
    typeof row.key === 'string' &&
    typeof row.action === 'string' &&
    validIntent(row.preprod) &&
    validIntent(row.prod)
  )
}

// Keep the observation only in this view, never in shared browser storage.
export async function refreshComparison(
  source: Source,
  previous: Comparison | undefined,
  cookie: string,
  send: typeof fetch,
): Promise<View> {
  const csrf = readCSRFCookie(cookie)
  const denied = { error: 'Sign in with fleet planning permission to compare.' }
  if (!csrf) return denied
  const retained =
    previous &&
    previous.repository === source.repository &&
    previous.ref === source.ref &&
    previous.environment === source.environment &&
    previous.layout === source.layout
      ? { result: previous }
      : {}
  try {
    const response = await send('/api/v1/fleet-config/plan', {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify(source),
    })
    if (response.status === 401 || response.status === 403) return denied
    if (!response.ok) {
      if (source.layout && response.status === 422) {
        const refusal = await response.json()
        return {
          ...retained,
          error:
            refusal?.error === 'unrepresentable-resource' &&
            typeof refusal.cause === 'string'
              ? refusal.cause
              : 'A profile assignment could not be resolved on this instance.',
        }
      }
      return {
        ...retained,
        error:
          response.status === 400
            ? 'Check the repository, ref and resource definitions for invalid or duplicate keys.'
            : response.status === 429
              ? 'Too many requests. Wait before refreshing.'
              : source.layout
                ? 'Could not read the repository or this instance. Check public access, the ref and the group, ADE and assignment files.'
                : 'Could not read the repository or the live groups. Check public access, the ref and all three files.',
      }
    }
    const result: Comparison = await response.json()
    if (
      result.repository !== source.repository ||
      result.ref !== source.ref ||
      result.environment !== source.environment ||
      result.layout !== source.layout ||
      !result.commit ||
      !result.observedAt ||
      (result.layout === 'portable'
        ? !Array.isArray(result.resources) ||
          !result.resources.every(
            (row) =>
              validRow(row) &&
              resourceKinds.includes(row.kind) &&
              validMembers(row.members),
          )
        : !result.bundleDigest ||
          !result.observedStateDigest ||
          !Array.isArray(result.groups) ||
          !result.groups.every(validRow))
    )
      throw new Error('Invalid comparison')
    return { result }
  } catch {
    return { ...retained, error: 'Could not refresh the comparison.' }
  }
}

function intent(value: Intent) {
  return value.path ? (
    <details>
      <summary>
        {value.state} · {value.path}
      </summary>
      <code className="break-all">{value.digest}</code>
    </details>
  ) : (
    'Unmanaged'
  )
}

const portableActions = new Map([
  ['create', 'Not present here'],
  ['update', 'Different here'],
  ['delete', 'Present here, absent in Git'],
  ['noop', 'Matches Git'],
  ['unmanaged', 'Unmanaged'],
])

export function ComparisonResult({ result, error }: View) {
  const portable = result?.layout === 'portable'
  const rows: (Group & { members?: Members })[] = result
    ? result.layout === 'portable'
      ? result.resources
      : result.groups
    : []
  const label = (row: Group | Resource) =>
    'kind' in row ? `${row.key} (${row.kind})` : row.key
  return (
    <>
      {error ? (
        <p role="alert">
          {result
            ? 'Stale - showing the last successful comparison.'
            : 'No comparison available.'}{' '}
          {error}
        </p>
      ) : null}
      {result ? (
        <>
          <p>
            GitHub {result.repository} · {result.ref} · commit{' '}
            <code className="break-all">{result.commit}</code> · observed{' '}
            <Timestamp value={{ kind: 'rfc3339', value: result.observedAt }} />
          </p>
          <h3>
            Intended {portable ? 'configuration' : 'groups'}: preprod versus
            prod
          </h3>
          {rows.length === 0 ? (
            <p>
              No {portable ? 'resources' : 'groups'} declared in either
              environment.
            </p>
          ) : (
            <Table
              caption={portable ? 'Intended configuration' : 'Intended groups'}
              rowKey={(row) => row.key}
              rows={rows.map((group) => ({
                ...group,
                difference:
                  group.preprod.digest === group.prod.digest
                    ? 'Same'
                    : 'Different',
              }))}
              columns={[
                {
                  key: 'key',
                  header: portable ? 'Resource' : 'Group',
                  primary: true,
                  render: label,
                },
                {
                  key: 'preprod',
                  header: 'Preprod',
                  render: (row) => intent(row.preprod),
                },
                {
                  key: 'prod',
                  header: 'Prod',
                  render: (row) => intent(row.prod),
                },
                {
                  key: 'difference',
                  header: 'Comparison',
                  render: (row) => row.difference,
                },
              ]}
            />
          )}
          <h3>Desired {result.environment} versus this instance</h3>
          {result.layout === 'portable' ? (
            <p>
              Only declared resources are compared. ADE definitions can differ
              between environments, but cannot be matched to local definitions
              by key yet. Nothing is applied.
            </p>
          ) : (
            <>
              <p>
                base/groups.json + environments/{result.environment}
                /groups.json. Other live groups stay unmanaged.
              </p>
              <details>
                <summary>Observation fingerprints</summary>
                <p className="break-all">Bundle: {result.bundleDigest}</p>
                <p className="break-all">Live: {result.observedStateDigest}</p>
              </details>
            </>
          )}
          {rows.length > 0 ? (
            <Table
              caption={
                portable
                  ? 'Read-only configuration comparison'
                  : 'Read-only group plan'
              }
              rowKey={(row) => row.key}
              rows={rows}
              columns={[
                {
                  key: 'key',
                  header: portable ? 'Resource' : 'Group',
                  primary: true,
                  render: label,
                },
                {
                  key: result.environment,
                  header: 'Desired',
                  render: (row) => intent(row[result.environment]),
                },
                {
                  key: 'action',
                  header: portable
                    ? 'Compared with this instance'
                    : 'Planned action',
                  render: (row) =>
                    portable ? (
                      <>
                        {portableActions.get(row.action) ??
                          'Unknown comparison'}
                        <MemberChanges
                          members={row.members}
                          subject="comparison"
                        />
                      </>
                    ) : (
                      row.action
                    ),
                },
              ]}
            />
          ) : (
            <p>No desired {portable ? 'resources' : 'groups'} to compare.</p>
          )}
        </>
      ) : null}
    </>
  )
}

export function GitComparison() {
  const [source, setSource] = useState<Source>({
    repository: '',
    ref: 'main',
    environment: 'preprod',
  })
  const [view, setView] = useState<View>({})
  const [busy, setBusy] = useState(false)
  function edit(next: Source) {
    setSource(next)
    setView({})
  }
  async function compare() {
    setBusy(true)
    try {
      setView(
        await refreshComparison(source, view.result, document.cookie, fetch),
      )
    } finally {
      setBusy(false)
    }
  }
  return (
    <Panel>
      <h2 className="ui-panel__title">Compare groups from GitHub</h2>
      <p>
        Use a public repository without credentials or sensitive data. This
        comparison is read-only. To change this installation, use{' '}
        <GitPlanLink />.
      </p>
      <details>
        <summary>Repository layout</summary>
        <p>
          Supply arrays of fleet v2 DynamicGroup documents in base/groups.json,
          environments/preprod/groups.json and environments/prod/groups.json.
          The portable layout also requires ade-definitions.json and
          profile-assignments.json in each of those directories, and reads
          static-groups.json, settings.json and platform-defaults.json where
          they exist. A StaticGroup spec there names serialNumbers. Supply
          ADEDefinition entries with profileName, platform, osMajor, osMinor,
          isMandatory, isSupervised, isMdmRemovable, awaitDeviceConfigured and
          skipSetupItems in the spec. A ProfileAssignment spec names a static
          group by groupKey and pins payloadIdentifier, revision and
          contentDigest (SHA-256). Prepare the local group key, group priority
          and exact library revision first. Use [] to inherit. A matching key
          replaces the whole resource. Only groups accept explicit absence.
        </p>
      </details>
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(event) => {
          event.preventDefault()
          void compare()
        }}
      >
        <Field id="git-repository" label="GitHub repository">
          <Input
            required
            disabled={busy}
            placeholder="owner/repository"
            value={source.repository}
            onChange={(event) =>
              edit({ ...source, repository: event.currentTarget.value })
            }
          />
        </Field>
        <Field id="git-ref" label="Ref">
          <Input
            required
            disabled={busy}
            value={source.ref}
            onChange={(event) =>
              edit({ ...source, ref: event.currentTarget.value })
            }
          />
        </Field>
        <Field id="git-layout" label="Repository layout">
          <NativeSelect
            disabled={busy}
            value={source.layout ?? 'groups'}
            onChange={(event) =>
              edit({
                ...source,
                layout:
                  event.currentTarget.value === 'portable'
                    ? 'portable'
                    : undefined,
              })
            }
          >
            <NativeSelectOption value="groups">Groups only</NativeSelectOption>
            <NativeSelectOption value="portable">
              All resources, including settings
            </NativeSelectOption>
          </NativeSelect>
        </Field>
        <Field id="git-environment" label="Desired environment">
          <NativeSelect
            disabled={busy}
            value={source.environment}
            onChange={(event) =>
              edit({
                ...source,
                environment:
                  event.currentTarget.value === 'prod' ? 'prod' : 'preprod',
              })
            }
          >
            <NativeSelectOption value="preprod">Preprod</NativeSelectOption>
            <NativeSelectOption value="prod">Prod</NativeSelectOption>
          </NativeSelect>
        </Field>
        <Button type="submit" disabled={busy}>
          {busy ? 'Comparing…' : view.result ? 'Refresh comparison' : 'Compare'}
        </Button>
      </form>
      <ComparisonResult {...view} />
    </Panel>
  )
}
