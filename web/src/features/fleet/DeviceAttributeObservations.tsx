import { useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  DataLoadingState,
  EmptyState,
  ErrorState,
  Panel,
  Table,
  type TableColumn,
} from '../../components'
import { consoleAPIErrorRetryable } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  deviceAttributeObservations,
  type CustomAttributeValue,
} from '../custom-attributes/custom-attributes-api'
import { observationColumns } from '../custom-attributes/observation-columns'

type Props = { readonly deviceId: string }

export function DeviceAttributeObservations({ deviceId }: Props) {
  const { hasCapability, deviceGroupScoped, sessionIdentity } =
    useCapabilities()
  const [scope, setScope] = useState({ identity: sessionIdentity, epoch: 0 })
  if (scope.identity !== sessionIdentity)
    setScope({ identity: sessionIdentity, epoch: scope.epoch + 1 })
  if (deviceGroupScoped || !hasCapability('custom-attributes.read', 'fleet'))
    return null
  return (
    <Panel>
      <h2>Custom attributes</h2>
      <Observations key={scope.epoch} deviceId={deviceId} />
    </Panel>
  )
}

function Observations({ deviceId }: Props) {
  const { state, reload } = useConsoleQuery({
    key: deviceId,
    load: (signal) => deviceAttributeObservations(deviceId, signal),
  })
  if (state.status === 'loading')
    return <DataLoadingState label="Loading custom attributes" />
  if (state.status !== 'ready')
    return (
      <ErrorState
        title="Custom attributes could not be loaded"
        message="No observations are shown for this device."
        action={
          consoleAPIErrorRetryable(state.failure) ? (
            <Button variant="secondary" onClick={reload}>
              Retry custom attributes
            </Button>
          ) : null
        }
      />
    )
  const { names, values } = state.data
  const columns: readonly TableColumn<CustomAttributeValue>[] = [
    {
      key: 'definitionId',
      header: 'Attribute',
      render: (value) => (
        <>
          {names.get(value.definitionId) ?? value.definitionId} (
          {value.valueType})
        </>
      ),
    },
    ...observationColumns,
  ]
  return (
    <Table
      caption="Device custom attribute observations"
      columns={columns}
      rows={values}
      rowKey={(value) => value.definitionId}
      empty={
        <EmptyState
          title="No custom attribute values reported"
          description="Values appear after this device reports a custom attribute."
        />
      }
    />
  )
}
