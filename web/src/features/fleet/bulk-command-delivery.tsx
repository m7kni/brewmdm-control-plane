import { useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import type { MDMCommandHistoryItem, OwnerApiClient } from '../../admin-api'
import { Button, Timestamp } from '../../components'
import { MDMCommandReceiptLink } from '../mdm-enrolments/MDMCommandHistory'
import { readMDMInBatches } from './all-devices-sources'

export interface BulkCommandReceipt {
  readonly enrolmentId: string
  readonly commandUuid: string
}

type Delivery =
  | { readonly kind: 'loading' | 'missing' | 'unavailable' }
  | {
      readonly kind: 'observed'
      readonly state: MDMCommandHistoryItem['state']
      readonly at: string
    }

function receiptKey({ enrolmentId, commandUuid }: BulkCommandReceipt) {
  return `${enrolmentId}:${commandUuid}`
}

function deliveryStatus(delivery: Delivery | undefined): ReactNode {
  switch (delivery?.kind) {
    case 'loading':
      return 'Reading delivery status…'
    case 'missing':
      return 'Command not in retained history.'
    case 'unavailable':
      return 'Delivery status unavailable.'
    case 'observed':
      return (
        <>
          {delivery.state.charAt(0).toUpperCase() + delivery.state.slice(1)}
          {' (MDM command history, checked '}
          <Timestamp value={{ kind: 'rfc3339', value: delivery.at }} />
          {').'}
        </>
      )
    default:
      return 'Queued at submission.'
  }
}

/** Refreshes retained history for queued receipts, never resending a command. */
export function BulkCommandDeliveryList({
  api,
  label = 'Queued command receipts',
  items,
}: {
  readonly api: Pick<OwnerApiClient, 'getMDMCommandHistory'>
  readonly label?: string
  readonly items: readonly {
    readonly key: string
    readonly content: ReactNode
    readonly receipt: BulkCommandReceipt | null
  }[]
}) {
  const [deliveries, setDeliveries] = useState(new Map<string, Delivery>())
  const [busy, setBusy] = useState(false)
  const running = useRef(false)
  const active = useRef(false)
  useLayoutEffect(() => {
    active.current = true
    return () => {
      active.current = false
    }
  }, [])
  const receipts = items.flatMap(({ receipt }) => (receipt ? [receipt] : []))

  async function refresh(selected: readonly BulkCommandReceipt[]) {
    if (running.current || !active.current) return
    running.current = true
    setBusy(true)
    setDeliveries((previous) => {
      const next = new Map(previous)
      for (const receipt of selected)
        next.set(receiptKey(receipt), { kind: 'loading' })
      return next
    })
    try {
      await readMDMInBatches(
        selected,
        async (receipt) => {
          const { enrolmentId, commandUuid } = receipt
          let delivery: Delivery
          try {
            const history = await api.getMDMCommandHistory(enrolmentId, {
              commandUuid,
            })
            const command = history.commands.find(
              (row) => row.commandUuid === commandUuid,
            )
            delivery =
              command === undefined
                ? { kind: 'missing' }
                : {
                    kind: 'observed',
                    state: command.state,
                    at: new Date().toISOString(),
                  }
          } catch {
            delivery = { kind: 'unavailable' }
          }
          if (active.current)
            setDeliveries((previous) =>
              new Map(previous).set(receiptKey(receipt), delivery),
            )
        },
        () => active.current,
      )
    } finally {
      running.current = false
      if (active.current) setBusy(false)
    }
  }

  return (
    <>
      {receipts.length > 1 ? (
        <Button
          variant="secondary"
          size="sm"
          disabled={busy}
          onClick={() => void refresh(receipts)}
        >
          Refresh all delivery statuses
        </Button>
      ) : null}
      <ul aria-label={label}>
        {items.map(({ key, content, receipt }) => (
          <li key={key}>
            {content}
            {receipt === null ? null : (
              <>
                {' '}
                <span>
                  {deliveryStatus(deliveries.get(receiptKey(receipt)))}
                </span>{' '}
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={busy}
                  onClick={() => void refresh([receipt])}
                >
                  Refresh delivery
                </Button>{' '}
                <MDMCommandReceiptLink {...receipt} />
              </>
            )}
          </li>
        ))}
      </ul>
    </>
  )
}
