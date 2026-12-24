import { useState } from 'react'

import type { MDMDeclarativeChannel } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Panel } from '../../components'
import {
  BetaProgrammeStatus,
  ChannelSummary,
  DeclarationDrift,
  ReceiptTable,
} from '../fleet/device-declarations-tab'
import { MDMCommandReceiptLink } from '../mdm-enrolments/MDMCommandHistory'
import { declarativeManagementAnchor } from './device-record-addressing'

export function EnrolmentDeclarations({
  channel,
  refresh,
}: {
  readonly channel: MDMDeclarativeChannel | undefined
  readonly refresh: () => Promise<boolean>
}) {
  const { hasCapability } = useCapabilities()
  const [accepted, setAccepted] = useState<{ commandUuid?: string } | null>(
    null,
  )
  const [refreshFailed, setRefreshFailed] = useState(false)

  return (
    <section aria-labelledby={declarativeManagementAnchor}>
      <h2 id={declarativeManagementAnchor}>Declarative device management</h2>
      {channel === undefined ? (
        <Panel>
          <p>No current declarative channel data is available.</p>
        </Panel>
      ) : (
        <>
          <p>
            Queued declarations are not applied declarations. Device reports
            show their actual state.
          </p>
          {accepted === null ? null : (
            <p role="status">
              {accepted.commandUuid === undefined ? (
                'Enablement request accepted. Waiting for the device to report.'
              ) : (
                <>
                  Sync request accepted.{' '}
                  <MDMCommandReceiptLink
                    enrolmentId={channel.enrolmentId}
                    commandUuid={accepted.commandUuid}
                  />
                </>
              )}
            </p>
          )}
          {refreshFailed ? (
            <p role="alert">
              The channel could not be refreshed. The last read is shown below.
              Use Refresh enrolment to check the current state.
            </p>
          ) : null}
          <ChannelSummary
            channel={channel}
            canOperate={hasCapability('operations.create') && !refreshFailed}
            reload={async (commandUuid) => {
              setAccepted({ commandUuid })
              setRefreshFailed(!(await refresh()))
            }}
          />
          {channel.manifestWithheld ? (
            <p>
              Assigned declarations are withheld until this channel reports its
              capabilities.
            </p>
          ) : null}
          <DeclarationDrift channel={channel} />
          <ReceiptTable channel={channel} />
          <BetaProgrammeStatus facts={channel.statusFacts} />
        </>
      )}
    </section>
  )
}
