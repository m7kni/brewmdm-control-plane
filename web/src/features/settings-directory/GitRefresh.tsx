import { Link } from 'react-router'
import { Button, QueryBoundary, Table, Timestamp } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/session-elevation'
import { useConsoleQuery } from '../../lib/use-console-query'
import { gitResourceKinds } from './git-resource-kinds'

type Resource = { kind: string; key: string; action: string }
type ADEDefinition = { key: string; state: string; cause?: string }
export type GitRefreshStatus = {
  connected: boolean
  refresh: null | {
    repository: string
    ref: string
    environment: string
    attemptedAt: string
    commit?: string
    observedAt?: string
    resources: Resource[]
    /** Definitions the comparison left out, or that Apple has not published. */
    adeDefinitions?: ADEDefinition[]
    failingSince?: string
    cause?: string
  }
}

const causes = new Map([
  [
    'access-refused',
    'GitHub refused access. Check that the saved token is valid and can read this repository.',
  ],
  [
    'invalid-files',
    'A file in Git is not valid. Prepare a plan after correcting it.',
  ],
  [
    'not-found',
    'The repository, branch or a groups.json file was not found. A private repository needs a token that can read it.',
  ],
  [
    'plan-refused',
    'Git and this installation cannot be planned together. Prepare a plan to see why.',
  ],
  [
    'rate-limited',
    'GitHub is limiting requests. A saved token raises the limit.',
  ],
  ['token-unavailable', 'The saved token could not be opened. Save it again.'],
  ['unreachable', 'GitHub could not be reached.'],
])

/** Reasons that saving a token can put right. */
const tokenCauses = new Set([
  'access-refused',
  'not-found',
  'rate-limited',
  'token-unavailable',
])

const actions = new Map([
  ['create', 'Create'],
  ['update', 'Change'],
  ['delete', 'Delete'],
])

const definitionStates = new Map([
  [
    'no-token',
    'not published, because no Automated Device Enrolment token is stored here.',
  ],
  [
    'waiting',
    'not published yet. Apple takes one ADE profile change at a time, and another comes first.',
  ],
  ['publishing', 'applied, and waiting for Apple to publish it.'],
  ['failed', 'not published by Apple last time. The next plan asks again.'],
  [
    'default-waiting',
    'left out until Apple publishes the ADE profile it names. Prepare another plan after that.',
  ],
])

function isStatus(value: unknown): value is GitRefreshStatus {
  if (typeof value !== 'object' || value === null) return false
  const { connected, refresh } = value as Partial<GitRefreshStatus>
  return (
    typeof connected === 'boolean' &&
    (refresh === null ||
      (typeof refresh === 'object' &&
        typeof refresh.repository === 'string' &&
        typeof refresh.attemptedAt === 'string' &&
        Array.isArray(refresh.resources) &&
        refresh.resources.every(
          (row) =>
            typeof row?.kind === 'string' &&
            typeof row.key === 'string' &&
            typeof row.action === 'string',
        ) &&
        (refresh.adeDefinitions === undefined ||
          (Array.isArray(refresh.adeDefinitions) &&
            refresh.adeDefinitions.every(
              (row) =>
                typeof row?.key === 'string' && typeof row.state === 'string',
            )))))
  )
}

export async function readGitRefresh(
  cookie: string,
  send: typeof fetch,
  signal?: AbortSignal,
): Promise<GitRefreshStatus> {
  const csrf = readCSRFCookie(cookie)
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await send('/api/v1/fleet-config/git-refresh', {
    credentials: 'same-origin',
    redirect: 'error',
    headers: { 'X-CSRF-Token': csrf },
    ...(signal === undefined ? {} : { signal }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const value: unknown = await response.json()
  if (!isStatus(value)) throw ConsoleAPIError.invalidResponse()
  return value
}

export function GitRefreshView({ status }: { status: GitRefreshStatus }) {
  const { connected, refresh } = status
  if (!connected)
    return (
      <p>
        No repository is saved. Save one, with its environment, and the server
        compares it every hour.
      </p>
    )
  if (refresh === null)
    return (
      <p>The first comparison has not finished. It starts within a minute.</p>
    )
  const changes = refresh.resources.filter(({ action }) => actions.has(action))
  const definitions = refresh.adeDefinitions ?? []
  return (
    <>
      {refresh.failingSince ? (
        <p role="alert">
          Out of date. Comparisons have failed since{' '}
          <Timestamp value={{ kind: 'rfc3339', value: refresh.failingSince }} />
          .{' '}
          {causes.get(refresh.cause ?? '') ??
            'This server could not finish the comparison.'}
          {tokenCauses.has(refresh.cause ?? '') ? (
            <>
              {' '}
              <Link to="/settings/features#git-credential">
                Repository token
              </Link>
            </>
          ) : null}
        </p>
      ) : null}
      {refresh.observedAt ? (
        <>
          <p>
            {refresh.failingSince ? 'Last result' : 'Compared'}:{' '}
            <Timestamp value={{ kind: 'rfc3339', value: refresh.observedAt }} />
            , {refresh.repository} ({refresh.environment}) at commit{' '}
            <code className="break-all">{refresh.commit}</code>.
          </p>
          {changes.length === 0 && definitions.length === 0 ? (
            <p>
              This installation matched Git at the last successful comparison.
              Prepare a new plan to check the current changes.
            </p>
          ) : null}
          {changes.length > 0 ? (
            <Table
              caption="Differences from Git"
              rowKey={(row) => `${row.kind}:${row.key}`}
              rows={changes}
              columns={[
                {
                  key: 'key',
                  header: 'Git key',
                  primary: true,
                  render: (row) => row.key,
                },
                {
                  key: 'kind',
                  header: 'Type',
                  render: (row) => gitResourceKinds.get(row.kind) ?? row.kind,
                },
                {
                  key: 'action',
                  header: 'Last comparison proposed',
                  render: (row) => actions.get(row.action),
                },
              ]}
            />
          ) : null}
          {definitions.map(({ key, state, cause }) => (
            <p key={`${state}:${key}`}>
              {state === 'default-waiting'
                ? 'Default ADE profile'
                : 'ADE profile'}{' '}
              {key}: {definitionStates.get(state) ?? state}
              {cause ? ` Reason: ${cause}.` : null}
            </p>
          ))}
        </>
      ) : null}
    </>
  )
}

/** The server's own comparison, hourly or after a push. Nothing here applies a change. */
export function GitRefresh() {
  const query = useConsoleQuery({
    key: 'git-refresh',
    load: (signal) => readGitRefresh(document.cookie, fetch, signal),
  })
  return (
    <section aria-labelledby="git-refresh-title">
      <h3 id="git-refresh-title">Last scheduled comparison</h3>
      <QueryBoundary
        state={query.state}
        subject="scheduled comparison"
        capability="fleet-config:plan"
        empty={{ when: () => false, view: null }}
        onRetry={query.reload}
      >
        {(status) => <GitRefreshView status={status} />}
      </QueryBoundary>
      <Button variant="secondary" onClick={query.reload}>
        Reload this result
      </Button>
    </section>
  )
}
