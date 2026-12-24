import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router'

import {
  createOwnerApiClient,
  OwnerApiError,
  type MDMLinkRecord,
  type MDMLinkSuggestionPage,
  type MDMLinkSuggestion,
} from '../../admin-api'
import { humanRoles, type SessionRole } from '../../auth-client'
import {
  Button,
  DataLoadingState,
  ListPage,
  Panel,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'

export function mayReviewLinks(
  role: SessionRole,
  canManage: boolean,
  scoped: boolean,
  ownerAuthority: boolean,
) {
  return !scoped && canManage && (ownerAuthority || role === humanRoles.Admin)
}

function useSuggestions(
  enabled: boolean,
  deviceId?: string,
  enrolmentId?: string,
  cursor?: string,
) {
  const [state, setState] = useState<
    MDMLinkSuggestionPage | 'loading' | 'failed' | 'disabled'
  >('loading')
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    if (!enabled) return
    let current = true
    void createOwnerApiClient()
      .getMDMLinkSuggestions(
        deviceId
          ? { deviceId }
          : enrolmentId
            ? { enrolmentId }
            : cursor
              ? { cursor }
              : undefined,
      )
      .then(
        (links) => {
          if (current) setState(links)
        },
        (error) => {
          if (current)
            setState(
              error instanceof OwnerApiError && error.status === 404
                ? 'disabled'
                : 'failed',
            )
        },
      )
    return () => {
      current = false
    }
  }, [revision, enabled, deviceId, enrolmentId, cursor])
  return {
    state,
    refresh: () => {
      setState('loading')
      setRevision((value) => value + 1)
    },
  }
}

type SuggestedRow = {
  deviceId: string
  href: string
  name: string
  serialNumber: string
  modelIdentifier: string
  match: string
}
const columns: readonly TableColumn<SuggestedRow>[] = [
  {
    key: 'name',
    header: 'Mac',
    primary: true,
    render: (row) => <Link to={row.href}>{row.name}</Link>,
  },
  {
    key: 'serialNumber',
    header: 'Serial number',
    render: (row) => row.serialNumber,
  },
  {
    key: 'modelIdentifier',
    header: 'Model',
    render: (row) => row.modelIdentifier,
  },
  { key: 'match', header: 'Link', render: (row) => row.match },
]

export function SuggestedLinksPage() {
  const [history, setHistory] = useState<string[]>([])
  const { state, refresh } = useSuggestions(
    true,
    undefined,
    undefined,
    history.at(-1),
  )
  const next = typeof state === 'object' ? state.nextCursor : undefined
  return (
    <ListPage
      title="All devices"
      actions={
        <Button variant="secondary" href="/devices">
          Clear filter
        </Button>
      }
    >
      <h2>Suggested links</h2>
      {state === 'loading' ? (
        <DataLoadingState label="Loading suggested links" rows={3} />
      ) : state === 'failed' ? (
        <Panel>
          Could not load suggested links.{' '}
          <Button onClick={refresh}>Try again</Button>
        </Panel>
      ) : state === 'disabled' ? (
        <p>MDM is unavailable.</p>
      ) : !state.items.length ? (
        <p>
          {next || history.length
            ? 'No suggested links on this page.'
            : 'No suggested links need review.'}
        </p>
      ) : (
        <Table
          caption="Suggested links"
          columns={columns}
          rows={state.items.flatMap((link) =>
            link.agents.map((agent) => ({
              ...agent,
              href:
                link.status === 'conflict'
                  ? `/devices/enrolments/${link.enrolmentId}`
                  : `/devices/${agent.deviceId}`,
              match:
                link.status === 'conflict' ? 'Conflicting claims' : 'Suggested',
            })),
          )}
          rowKey={(row) => row.deviceId}
          layout="cards"
        />
      )}
      {history.length > 0 && (
        <Button
          variant="secondary"
          onClick={() => {
            refresh()
            setHistory(history.slice(0, -1))
          }}
        >
          Previous page
        </Button>
      )}
      {next && (
        <Button
          variant="secondary"
          onClick={() => {
            refresh()
            setHistory([...history, next])
          }}
        >
          Next page
        </Button>
      )}
    </ListPage>
  )
}

function when(time: string | null) {
  return time ? (
    <Timestamp value={{ kind: 'rfc3339', value: time }} />
  ) : (
    'Not reported'
  )
}

type Comparison = { field: string; agent: ReactNode; enrolment: ReactNode }
const comparisonColumns: readonly TableColumn<Comparison>[] = [
  {
    key: 'field',
    header: 'Compare',
    primary: true,
    render: (row) => row.field,
  },
  { key: 'agent', header: 'Agent', render: (row) => row.agent },
  { key: 'enrolment', header: 'MDM enrolment', render: (row) => row.enrolment },
]

function compare(agent: MDMLinkRecord, enrolment: MDMLinkRecord): Comparison[] {
  return [
    {
      field: 'Serial number',
      agent: agent.serialNumber,
      enrolment: enrolment.serialNumber,
    },
    {
      field: 'Model',
      agent: agent.modelIdentifier,
      enrolment: enrolment.modelIdentifier,
    },
    {
      field: 'macOS version',
      agent: agent.osVersion,
      enrolment: enrolment.osVersion,
    },
    {
      field: 'Last contact',
      agent: when(agent.lastContactAt),
      enrolment: when(enrolment.lastContactAt),
    },
    {
      field: 'Enrolled',
      agent: when(agent.enrolledAt),
      enrolment: when(enrolment.enrolledAt),
    },
  ]
}

export function SuggestedLinkReview({
  record,
  onResolved,
}: {
  readonly record:
    { deviceId: string } | { enrolmentId: string; pending: boolean }
  readonly onResolved: () => void
}) {
  const enabled = 'deviceId' in record || record.pending
  const { state, refresh } = useSuggestions(
    enabled,
    'deviceId' in record ? record.deviceId : undefined,
    'enrolmentId' in record ? record.enrolmentId : undefined,
  )
  const [outcome, setOutcome] = useState<
    'ready' | 'saving' | 'failed' | 'verified' | 'rejected'
  >('ready')
  if (outcome === 'verified' || outcome === 'rejected')
    return (
      <p role="status">
        {outcome === 'verified' ? 'Link confirmed.' : 'Link rejected.'}
      </p>
    )
  if (!enabled || state === 'loading' || state === 'disabled') return null
  if (state === 'failed' || outcome === 'failed')
    return (
      <Panel>
        <p role="alert">
          {outcome === 'failed'
            ? 'The link could not be confirmed or rejected. Refresh to check its current state.'
            : 'Could not check for a suggested link.'}
        </p>
        <Button
          onClick={() => {
            setOutcome('ready')
            refresh()
          }}
        >
          Refresh
        </Button>
      </Panel>
    )
  const link = state.items.find((item) =>
    'enrolmentId' in record
      ? item.enrolmentId === record.enrolmentId
      : item.agents.some((agent) => agent.deviceId === record.deviceId),
  )
  if (!link) return null
  const saving = outcome === 'saving'
  async function resolve(suggestion: MDMLinkSuggestion, choice: string | null) {
    setOutcome('saving')
    try {
      await createOwnerApiClient().reviewMDMLink(suggestion, choice)
      setOutcome(choice === null ? 'rejected' : 'verified')
      onResolved()
    } catch {
      setOutcome('failed')
    }
  }
  return (
    <Panel>
      <h2>Suggested link</h2>
      <p>
        The agent and MDM records look like the same Mac. This is only a
        suggestion. Group profiles and scripts will not reach this Mac through
        this link until you confirm it.
      </p>
      {link.status === 'conflict' && (
        <p>
          Check each agent record and confirm only the one that belongs to this
          MDM enrolment. The other agents will stay separate.
        </p>
      )}
      {link.agents.map((agent) => (
        <section key={agent.deviceId} aria-label={agent.name}>
          <h3>{agent.name}</h3>
          <p>Last report {when(agent.lastReportAt)}</p>
          <p>
            Agent ID <code>{agent.deviceId}</code>
          </p>
          <Table
            caption={`Compare ${agent.name} with the MDM enrolment`}
            columns={comparisonColumns}
            rows={compare(agent, link.enrolment)}
            rowKey={(row) => row.field}
            layout="cards"
          />
          <Button
            disabled={saving}
            onClick={() => void resolve(link, agent.deviceId)}
          >
            Confirm this link
          </Button>
        </section>
      ))}
      {link.agents.length > 1 && (
        <p>
          Reject this suggestion only if none of these agents belongs to the
          enrolled Mac.
        </p>
      )}
      <Button
        variant="secondary"
        disabled={saving}
        onClick={() => void resolve(link, null)}
      >
        Not the same Mac
      </Button>
    </Panel>
  )
}
