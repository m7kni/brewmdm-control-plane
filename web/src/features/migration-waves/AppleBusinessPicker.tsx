import { useState } from 'react'
import { Input } from '@m7kni/ui'

import {
  Button,
  EmptyState,
  Field,
  QueryBoundary,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import { toggledSelection } from '../enrolment-hub/enrolment-hub'
import type {
  AppleBusinessDevice,
  AppleBusinessDevicePage,
  MigrationWavesAPI,
} from './migration-waves-api'

type Row = AppleBusinessDevice & { readonly select: boolean }

/** One page of the synced list, with a box to tick for each device. */
export function AppleBusinessDevices({
  page,
  selected,
  disabled,
  onSelected,
}: {
  readonly page: AppleBusinessDevicePage
  readonly selected: ReadonlySet<string>
  readonly disabled: boolean
  readonly onSelected: (selected: ReadonlySet<string>) => void
}) {
  if (page.observedAt === null)
    return (
      <EmptyState
        title="Apple Business has not been read yet"
        description="Connect an Apple Business API account in Settings, or paste the serial numbers instead."
      />
    )
  if (page.devices.length === 0)
    return (
      <EmptyState
        title="No devices to add"
        description="Devices already enrolled here or already in an open wave are left out."
      />
    )
  const columns: readonly TableColumn<Row>[] = [
    {
      key: 'select',
      header: 'Select',
      hideable: false,
      render: ({ serialNumber, select }) => (
        <input
          type="checkbox"
          aria-label={`Select ${serialNumber}`}
          checked={select}
          disabled={disabled}
          onChange={(event) =>
            onSelected(
              toggledSelection(
                selected,
                serialNumber,
                event.currentTarget.checked,
              ),
            )
          }
        />
      ),
    },
    {
      key: 'serialNumber',
      header: 'Serial number',
      primary: true,
      render: (device) => device.serialNumber,
    },
    {
      key: 'productFamily',
      header: 'Product family',
      render: (device) => device.productFamily ?? 'Not reported',
    },
    {
      key: 'assignedHere',
      header: 'Assigned to',
      render: (device) =>
        device.assignedHere ? 'This service' : 'Another service, or none',
    },
  ]
  return (
    <>
      <p>
        Read from Apple{' '}
        <Timestamp value={{ kind: 'rfc3339', value: page.observedAt }} />.
        Devices already enrolled here or in an open wave are left out.
      </p>
      <Table
        caption="Apple Business devices"
        columns={columns}
        rows={page.devices.map((device) => ({
          ...device,
          select: selected.has(device.serialNumber),
        }))}
        rowKey={(device) => device.serialNumber}
      />
      <Button
        variant="outline"
        size="sm"
        disabled={disabled}
        onClick={() =>
          onSelected(
            new Set([
              ...selected,
              ...page.devices.map((device) => device.serialNumber),
            ]),
          )
        }
      >
        Select all on this page
      </Button>
    </>
  )
}

/** Search the synced Apple Business list. The selection outlives a search. */
export function AppleBusinessPicker({
  api,
  selected,
  disabled,
  onSelected,
}: {
  readonly api: MigrationWavesAPI
  readonly selected: ReadonlySet<string>
  readonly disabled: boolean
  readonly onSelected: (selected: ReadonlySet<string>) => void
}) {
  const [draft, setDraft] = useState('')
  const [query, setQuery] = useState<{
    readonly search: string
    readonly cursor: string | null
  }>({ search: '', cursor: null })
  const { state, reload } = useConsoleQuery({
    key: `apple-business-devices:${query.search}:${query.cursor ?? ''}`,
    load: (signal) => api.appleDevices(query.search, query.cursor, signal),
    missing: 'The latest Apple Business list',
  })
  const search = () => setQuery({ search: draft.trim(), cursor: null })
  return (
    <>
      <Field id="migration-wave-apple-search" label="Search by serial number">
        <Input
          type="search"
          value={draft}
          disabled={disabled}
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={(event) => {
            if (event.key !== 'Enter') return
            // Enter searches here; it must not submit the dialog's form.
            event.preventDefault()
            search()
          }}
        />
      </Field>
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="secondary" disabled={disabled} onClick={search}>
          Search
        </Button>
        <span role="status">{selected.size} selected</span>
        <Button
          variant="outline"
          disabled={disabled || selected.size === 0}
          onClick={() => onSelected(new Set())}
        >
          Clear selection
        </Button>
      </div>
      <QueryBoundary
        state={state}
        subject="Apple Business devices"
        capability="fleet.read"
        onRetry={reload}
        empty={{ when: () => false, view: null }}
      >
        {(page) => (
          <>
            <AppleBusinessDevices
              page={page}
              selected={selected}
              disabled={disabled}
              onSelected={onSelected}
            />
            <div className="flex flex-wrap gap-3">
              {query.cursor === null ? null : (
                <Button
                  variant="secondary"
                  disabled={disabled}
                  onClick={() => setQuery({ ...query, cursor: null })}
                >
                  First devices
                </Button>
              )}
              {page.nextCursor === null ? null : (
                <Button
                  variant="secondary"
                  disabled={disabled}
                  onClick={() =>
                    setQuery({ ...query, cursor: page.nextCursor })
                  }
                >
                  Next devices
                </Button>
              )}
            </div>
          </>
        )}
      </QueryBoundary>
    </>
  )
}
