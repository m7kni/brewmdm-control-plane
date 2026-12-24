import { useState } from 'react'
import type { MDMCommandHistoryItem, OwnerApiClient } from '../../admin-api'
import { Button, Timestamp } from '../../components'
import { MDMCommandReceiptLink } from '../mdm-enrolments/MDMCommandHistory'

type Delivery =
  | { readonly kind: 'receipt' | 'loading' | 'missing' | 'unavailable' }
  | {
      readonly kind: 'observed'
      readonly state: MDMCommandHistoryItem['state']
      readonly at: string
    }

export function BulkCommandDelivery({
  enrolmentId,
  commandUuid,
  api,
}: {
  readonly enrolmentId: string
  readonly commandUuid: string
  readonly api: Pick<OwnerApiClient, 'getMDMCommandHistory'>
}) {
  const [delivery, setDelivery] = useState<Delivery>({ kind: 'receipt' })

  async function refresh() {
    setDelivery({ kind: 'loading' })
    try {
      const history = await api.getMDMCommandHistory(enrolmentId, {
        commandUuid,
      })
      const command = history.commands.find(
        (row) => row.commandUuid === commandUuid,
      )
      setDelivery(
        command === undefined
          ? { kind: 'missing' }
          : {
              kind: 'observed',
              state: command.state,
              at: new Date().toISOString(),
            },
      )
    } catch {
      setDelivery({ kind: 'unavailable' })
    }
  }

  return (
    <>
      <span>
        {delivery.kind === 'receipt' ? 'Queued at submission.' : null}
        {delivery.kind === 'loading' ? 'Reading delivery status…' : null}
        {delivery.kind === 'missing'
          ? 'Command not in retained history.'
          : null}
        {delivery.kind === 'unavailable'
          ? 'Delivery status unavailable.'
          : null}
        {delivery.kind === 'observed' ? (
          <>
            {delivery.state.charAt(0).toUpperCase() + delivery.state.slice(1)}
            {' (MDM command history, checked '}
            <Timestamp value={{ kind: 'rfc3339', value: delivery.at }} />
            {').'}
          </>
        ) : null}
      </span>{' '}
      <Button
        variant="ghost"
        size="sm"
        disabled={delivery.kind === 'loading'}
        onClick={() => void refresh()}
      >
        Refresh delivery
      </Button>{' '}
      <MDMCommandReceiptLink
        enrolmentId={enrolmentId}
        commandUuid={commandUuid}
      />
    </>
  )
}
