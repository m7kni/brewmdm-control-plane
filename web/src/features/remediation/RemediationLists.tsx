import { NativeSelect } from '@m7kni/ui'
import { useState } from 'react'
import {
  Button,
  Field,
  FilterBar,
  IdentifierCopy,
  Panel,
  Table,
  type EntityPickerOption,
  type TableColumn,
  type TableSort,
} from '../../components'
import type { RemediationRing, RingSetting } from './remediation-api'
import { describeEffectiveRingRate } from './remediation-thresholds'

const rings: readonly RemediationRing[] = ['canary', 'early', 'broad']

type RingRow = {
  readonly ring: RemediationRing
  readonly enabled: boolean
  readonly promoted: boolean
  readonly setting: RingSetting | undefined
  readonly editRate: () => void
}

export type PendingRingChange = {
  readonly ring: RemediationRing
  readonly kind: 'enable' | 'promote'
  readonly enabled: boolean
}

export function RemediationRings({
  items,
  promotedRings,
  busy,
  onChange,
  onEditRate,
}: {
  readonly items: readonly RingSetting[]
  readonly promotedRings: readonly RemediationRing[]
  readonly busy: boolean
  readonly onChange: (change: PendingRingChange) => void
  readonly onEditRate: (ring: RemediationRing) => void
}) {
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState<TableSort<'ring'> | null>(null)
  const rows: RingRow[] = rings
    .filter((ring) => ring.includes(search.trim().toLowerCase()))
    .map((ring) => {
      const setting = items.find((item) => item.ring === ring)
      return {
        ring,
        enabled: setting?.enabled ?? false,
        promoted: promotedRings.includes(ring),
        setting,
        editRate: () => onEditRate(ring),
      }
    })
  if (sort !== null) {
    const sign = sort.direction === 'ascending' ? 1 : -1
    rows.sort((left, right) => sign * left.ring.localeCompare(right.ring))
  }
  const columns: readonly TableColumn<RingRow, 'ring'>[] = [
    {
      key: 'ring',
      header: 'Ring',
      primary: true,
      sortKey: 'ring',
      render: ({ ring }) => ring,
    },
    {
      key: 'enabled',
      header: 'Enabled',
      render: ({ ring, enabled }) => (
        <label>
          <input
            type="checkbox"
            disabled={busy}
            checked={enabled}
            onChange={(event) =>
              onChange({
                ring,
                kind: 'enable',
                enabled: event.currentTarget.checked,
              })
            }
          />{' '}
          Explicitly enable this ring
        </label>
      ),
    },
    {
      key: 'promoted',
      header: 'Promotion',
      render: ({ ring, promoted }) =>
        ring === 'canary' ? (
          'Not applicable'
        ) : (
          <label>
            <input
              type="checkbox"
              disabled={busy}
              checked={promoted}
              onChange={(event) =>
                onChange({
                  ring,
                  kind: 'promote',
                  enabled: event.currentTarget.checked,
                })
              }
            />{' '}
            Explicitly promote to {ring}
          </label>
        ),
    },
    {
      key: 'setting',
      header: 'Rate limit',
      render: ({ setting }) =>
        setting ? describeEffectiveRingRate(setting) : 'No saved limit',
    },
    {
      key: 'editRate',
      header: 'Actions',
      render: ({ ring, editRate }) => (
        <Button
          type="button"
          variant="secondary"
          size="sm"
          disabled={busy}
          onClick={editRate}
          aria-label={`Edit ${ring} rate limit`}
        >
          Edit rate limit
        </Button>
      ),
    },
  ]
  return (
    <Panel as="div">
      <section className="remediation-list" aria-labelledby="remediation-rings">
        <h2 id="remediation-rings">Bounded rollout rings</h2>
        <FilterBar label="Rollout ring list controls">
          <Field id="remediation-ring-search" label="Search rings">
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.currentTarget.value)}
            />
          </Field>
        </FilterBar>
        <Table
          caption="Bounded rollout rings"
          density="dense"
          columns={columns}
          sort={sort}
          onSortChange={setSort}
          rows={rows}
          rowKey={({ ring }) => ring}
          empty="No rollout rings match this search."
        />
      </section>
    </Panel>
  )
}

type ExclusionType = 'group' | 'package'
type ExclusionRow = {
  readonly type: ExclusionType
  readonly id: string
  readonly name: string
}

export function RemediationExclusions({
  packages,
  groupIds,
  pickerOptions,
  pickerError,
  busy,
  onAdd,
}: {
  readonly packages: readonly string[]
  readonly groupIds: readonly string[]
  readonly pickerOptions: readonly EntityPickerOption[]
  readonly pickerError: string
  readonly busy: boolean
  readonly onAdd: () => void
}) {
  const [search, setSearch] = useState('')
  const [type, setType] = useState<ExclusionType | ''>('')
  const [sort, setSort] = useState<TableSort<'name' | 'type'>>({
    key: 'name',
    direction: 'ascending',
  })
  const names = new Map(
    pickerOptions.flatMap((option) =>
      option.kind === 'group'
        ? [[option.identifier, option.name] as const]
        : [],
    ),
  )
  const needle = search.trim().toLowerCase()
  const sign = sort.direction === 'ascending' ? 1 : -1
  const exclusions: ExclusionRow[] = [
    ...packages.map((id) => ({ type: 'package' as const, id, name: id })),
    ...groupIds.map((id) => ({
      type: 'group' as const,
      id,
      name: names.get(id) || id,
    })),
  ]
  const rows = exclusions
    .filter(
      (row) =>
        (type === '' || type === row.type) &&
        [row.name, row.id].some((value) =>
          value.toLowerCase().includes(needle),
        ),
    )
    .sort(
      (left, right) =>
        sign * left[sort.key].localeCompare(right[sort.key]) ||
        left.name.localeCompare(right.name),
    )
  const columns: readonly TableColumn<ExclusionRow, 'name' | 'type'>[] = [
    {
      key: 'name',
      header: 'Name',
      primary: true,
      sortKey: 'name',
      render: ({ type, id, name }) => {
        const identifier = (
          <IdentifierCopy
            value={id}
            label={type === 'group' ? 'group ID' : 'package identity'}
          />
        )
        return name === id ? (
          identifier
        ) : (
          <details>
            <summary>{name}</summary>
            {identifier}
          </details>
        )
      },
    },
    {
      key: 'type',
      header: 'Type',
      sortKey: 'type',
      render: ({ type }) => (type === 'group' ? 'Group' : 'Formula package'),
    },
  ]
  return (
    <Panel as="div">
      <section
        className="remediation-list"
        aria-labelledby="remediation-exclusions"
      >
        <h2 id="remediation-exclusions">Automatic-remediation exclusions</h2>
        <FilterBar label="Exclusion list controls">
          <Field id="remediation-exclusion-search" label="Search exclusions">
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.currentTarget.value)}
            />
          </Field>
          <Field id="remediation-exclusion-type" label="Exclusion type">
            <NativeSelect
              value={type}
              onChange={(event) =>
                setType(event.currentTarget.value as ExclusionType | '')
              }
            >
              <option value="">All types</option>
              <option value="package">Formula packages</option>
              <option value="group">Groups</option>
            </NativeSelect>
          </Field>
          <Button
            variant="secondary"
            type="button"
            disabled={busy}
            onClick={onAdd}
          >
            Add exclusions
          </Button>
        </FilterBar>
        <Table
          caption="Automatic-remediation exclusions"
          density="dense"
          columns={columns}
          sort={sort}
          onSortChange={setSort}
          rows={rows}
          rowKey={({ type, id }) => `${type}:${id}`}
          empty={
            exclusions.length === 0
              ? 'No packages or groups are excluded.'
              : 'No exclusions match these filters.'
          }
        />
        {pickerError === '' ? null : <p role="alert">{pickerError}</p>}
      </section>
    </Panel>
  )
}
