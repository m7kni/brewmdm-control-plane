import { Timestamp } from '../../components/timestamp'
import { NativeSelect } from '@m7kni/ui'
import { useState } from 'react'
import { Button, Dialog, Field, QueryBoundary, Table } from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createVersionLockApi,
  type FormulaVersion,
  type ManifestComparison,
  type VersionLockManifest,
} from './version-lock-api'

export function VersionLockCompare({
  open,
  onClose,
  manifests,
}: {
  readonly open: boolean
  readonly onClose: () => void
  readonly manifests: readonly VersionLockManifest[]
}) {
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [submitted, setSubmitted] = useState(false)
  const selectedFrom = manifests.find(
    (manifest) => manifest.manifestDigest === from,
  )
  const selectedTo = manifests.find(
    (manifest) => manifest.manifestDigest === to,
  )
  const options = manifests.map((manifest) => (
    <option key={manifest.manifestDigest} value={manifest.manifestDigest}>
      {manifest.snapshotId} ·{' '}
      <Timestamp value={{ kind: 'rfc3339', value: manifest.createdAt }} /> ·{' '}
      {manifest.manifestDigest}
    </option>
  ))
  return (
    <Dialog
      dirty={false}
      open={open}
      title="Compare manifests"
      onClose={() => {
        setSubmitted(false)
        onClose()
      }}
    >
      <p>
        Choose the two sides to compare. This only shows formula additions,
        removals and exact version or revision changes. It does not suggest an
        upgrade or change an assignment.
      </p>
      <form
        onSubmit={(event) => {
          event.preventDefault()
          if (selectedFrom && selectedTo) setSubmitted(true)
        }}
      >
        <Field id="version-lock-compare-from" label="From manifest">
          <NativeSelect
            value={selectedFrom?.manifestDigest ?? ''}
            onChange={(event) => {
              setFrom(event.currentTarget.value)
              setSubmitted(false)
            }}
          >
            <option value="">Select a manifest</option>
            {options}
          </NativeSelect>
        </Field>
        <Field id="version-lock-compare-to" label="To manifest">
          <NativeSelect
            value={selectedTo?.manifestDigest ?? ''}
            onChange={(event) => {
              setTo(event.currentTarget.value)
              setSubmitted(false)
            }}
          >
            <option value="">Select a manifest</option>
            {options}
          </NativeSelect>
        </Field>
        <Button
          type="submit"
          disabled={!selectedFrom || !selectedTo || submitted}
        >
          Compare
        </Button>
      </form>
      {submitted && selectedFrom && selectedTo && (
        <ComparisonResult key={`${from}:${to}`} from={from} to={to} />
      )}
    </Dialog>
  )
}

function ComparisonResult({
  from,
  to,
}: {
  readonly from: string
  readonly to: string
}) {
  const { state, reload } = useConsoleQuery<readonly ManifestComparison[]>({
    key: `${from}:${to}`,
    load: (signal) => createVersionLockApi().compare(from, to, signal),
  })
  return (
    <QueryBoundary
      state={state}
      subject="manifest comparison"
      capability="fleet.read"
      onRetry={reload}
      empty={{
        when: (rows) => rows.length === 0,
        view: <p>No formula version or revision differences.</p>,
      }}
    >
      {(rows) => (
        <Table
          caption="Manifest formula differences"
          columns={[
            {
              key: 'identity',
              header: 'Formula',
              primary: true,
              render: (row) => row.identity,
            },
            {
              key: 'kind',
              header: 'Change',
              render: (row) =>
                ({ added: 'Added', removed: 'Removed', changed: 'Changed' })[
                  row.kind
                ],
            },
            {
              key: 'from',
              header: 'From',
              render: (row) => exactVersion(row.from),
            },
            { key: 'to', header: 'To', render: (row) => exactVersion(row.to) },
          ]}
          rows={rows}
          rowKey={(row) => row.identity}
          layout="cards"
        />
      )}
    </QueryBoundary>
  )
}

function exactVersion(value: FormulaVersion | null): string {
  return value === null
    ? 'Not in manifest'
    : `${value.version} (revision ${value.revision})`
}
