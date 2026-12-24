import { useCallback } from 'react'
import type { OwnerApiClient } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Field, validateUUIDIdentifier } from '../../components'
import {
  EntityPicker,
  type EntityPickerOption,
} from '../../components/entity-picker'
import { consoleAPIErrorIsPermission } from '../../lib/console-api-error'
import { createDeviceGroupsAPI } from '../fleet/device-groups-api'
import { useDeviceSourcePager } from '../fleet/device-source-pager'

export type DiagnosticsTarget = { readonly id: string; readonly name?: string }

// The pager tracks a refusal per source and session. Groups and devices have
// different permissions, so give each source its own stable identity.
const identifyTargets = {
  group: (option: EntityPickerOption) => option.identifier,
  device: (option: EntityPickerOption) => option.identifier,
}

export function DiagnosticsTargetPicker({
  api,
  scope,
  id,
  label,
  target,
  onChange,
  disabled = false,
  error,
}: {
  readonly api: Pick<OwnerApiClient, 'listDevices'>
  readonly scope: 'group' | 'device'
  readonly id: string
  readonly label: string
  readonly target: DiagnosticsTarget
  readonly onChange: (target: DiagnosticsTarget) => void
  readonly disabled?: boolean
  readonly error?: string
}) {
  const { hasCapability, sessionIdentity } = useCapabilities()
  const mayList = hasCapability(
    scope === 'group' ? 'device-groups.read' : 'fleet.read',
  )
  const plural = scope === 'group' ? 'groups' : 'devices'
  const readPage = useCallback(
    async (cursor?: string) => {
      const query = cursor === undefined ? undefined : { cursor }
      if (scope === 'group') {
        const page = await createDeviceGroupsAPI().list(query)
        return {
          nextCursor: page.nextCursor,
          items: page.items.map((group): EntityPickerOption => ({
            kind: 'group',
            identifier: group.id,
            name: group.name,
            memberCount: group.memberCount,
          })),
        }
      }
      const page = await api.listDevices(query)
      return {
        nextCursor: page.nextCursor,
        items: page.items.map((device): EntityPickerOption => ({
          kind: 'device',
          identifier: device.id,
          name: device.deviceName?.trim() || device.name,
          serialNumber: device.facts?.serialNumber ?? null,
          status: device.authorityStatus,
          context: device.logicalName ?? undefined,
        })),
      }
    },
    [api, scope],
  )
  const { state, data, readNext } = useDeviceSourcePager(
    sessionIdentity,
    0,
    mayList,
    readPage,
    identifyTargets[scope],
    plural,
  )
  if (!mayList || state.status === 'error' || state.status === 'unavailable')
    return (
      <>
        {mayList ? <p role="status">Could not load {plural}.</p> : null}
        <Field id={id} label={`${label} ID`} error={error}>
          <input
            id={id}
            className="ui-machine-value"
            value={target.id}
            onChange={(event) => onChange({ id: event.currentTarget.value })}
            required
            disabled={disabled}
          />
        </Field>
        {mayList &&
        state.status === 'error' &&
        !consoleAPIErrorIsPermission(state.failure) ? (
          <Button
            type="button"
            variant="secondary"
            disabled={disabled}
            onClick={readNext}
          >
            Retry loading {plural}
          </Button>
        ) : null}
      </>
    )

  const options = data?.items ?? []
  const hasMore = data !== null && data.nextCursor !== null
  const refreshing = 'refreshing' in state && state.refreshing
  return (
    <div
      onKeyDown={(event) => {
        if (
          event.key === 'Enter' &&
          event.target instanceof HTMLInputElement &&
          event.target.type === 'search'
        )
          event.preventDefault()
      }}
    >
      <EntityPicker
        id={id}
        label={label}
        entityKind={scope}
        options={options}
        selectedIdentifiers={target.id === '' ? [] : [target.id]}
        onChange={(identifiers) => {
          const selectedId = identifiers[0] ?? ''
          const option = options.find(
            (candidate) => candidate.identifier === selectedId,
          )
          onChange({
            id: selectedId,
            name: option?.kind === scope ? option.name : undefined,
          })
        }}
        validateIdentifier={validateUUIDIdentifier}
        selectionLimit={1}
        disabled={disabled}
        emptyMessage={
          state.status === 'loading' ? `Loading ${plural}…` : undefined
        }
      />
      {error === undefined ? null : <p role="alert">{error}</p>}
      {hasMore ? (
        <>
          <p>Search checks the {plural} loaded so far.</p>
          <Button
            type="button"
            variant="secondary"
            disabled={disabled || refreshing}
            onClick={readNext}
          >
            {state.status === 'partial'
              ? `Retry loading ${plural}`
              : `Load more ${plural}`}
          </Button>
        </>
      ) : null}
    </div>
  )
}
