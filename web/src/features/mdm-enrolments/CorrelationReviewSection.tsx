import { useEffect, useState } from 'react'

import {
  createOwnerApiClient,
  type MDMUncorrelatedEnrolment,
} from '../../admin-api'
import {
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  RefreshButton,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import {
  correlationReviewRows,
  type CorrelationRow,
} from './correlation-review-model'

const ownerApi = createOwnerApiClient()

const columns: readonly TableColumn<CorrelationRow>[] = [
  {
    key: 'channel',
    header: 'Device channel',
    primary: true,
    render: (row) => row.channel,
  },
  {
    key: 'correlation',
    header: 'Correlation',
    render: (row) => row.correlation,
  },
  { key: 'evidence', header: 'Evidence', render: (row) => row.evidence },
  {
    key: 'evaluatedAt',
    header: 'Evaluated',
    render: (row) => (
      <Timestamp value={{ kind: 'rfc3339', value: row.evaluatedAt }} />
    ),
  },
]

type LoadState = 'loading' | 'ready' | 'failed'

// MDM device channels with no link to an agent-managed device or a conflicting
// one. Correlation is review evidence, never ownership. It loads when the
// drawer opens, so the enrolment list is the page and this is a list action.
export function CorrelationReviewSection() {
  const [items, setItems] = useState<readonly MDMUncorrelatedEnrolment[]>([])
  const [state, setState] = useState<LoadState>('loading')
  // Refresh bumps this to run the effect again; a stale reply is ignored by
  // the effect's own cancelled flag, so no ref is read in the cleanup.
  const [reads, setReads] = useState(0)
  useEffect(() => {
    let cancelled = false
    void ownerApi.getUncorrelatedMDMEnrolments().then(
      (loaded) => {
        if (cancelled) return
        setItems(loaded)
        setState('ready')
      },
      () => {
        if (!cancelled) setState('failed')
      },
    )
    return () => {
      cancelled = true
    }
  }, [reads])
  const refresh = () => {
    setState('loading')
    setReads((count) => count + 1)
  }

  return (
    <>
      <p>
        MDM device channels with no link to an agent-managed device or a
        conflicting one. Correlation is review evidence, not ownership.
      </p>
      <RefreshButton onClick={refresh} disabled={state === 'loading'} />
      {state === 'loading' && items.length === 0 ? (
        <DataLoadingState
          label="Loading uncorrelated MDM enrolments"
          rows={3}
        />
      ) : state === 'failed' && items.length === 0 ? (
        <DataErrorState
          subject="uncorrelated MDM enrolments"
          unchanged="No MDM enrolment result is available to show."
          action={<RefreshButton onClick={refresh} />}
        />
      ) : items.length === 0 ? (
        <DataEmptyState
          kind="no-data"
          subject="uncorrelated MDM enrolments"
          description="No MDM device channels currently need correlation review."
        />
      ) : (
        <Table
          caption="Device channels needing correlation review"
          columns={columns}
          rows={correlationReviewRows(items)}
          rowKey={(row) => row.key}
          layout="cards"
        />
      )}
    </>
  )
}
