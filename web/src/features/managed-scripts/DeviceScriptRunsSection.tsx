import { useState } from 'react'
import { Button } from '../../components'
import type { ManagedScriptsApiClient } from './managed-scripts-api'
import { RunScriptNowDialog } from './RunScriptNowDialog'
import { ScriptRunsPanel } from './ScriptRunsPanel'

/** Device-level "Run script now" trigger for a Mac's Actions menu or Activity tab. */
export function RunScriptOnDeviceAction({
  deviceId,
  deviceName,
  portal = false,
  client,
  onConfirmationOpenChange,
  onQueued,
}: {
  readonly deviceId: string
  readonly deviceName: string
  readonly portal?: boolean
  readonly client?: Pick<ManagedScriptsApiClient, 'list' | 'runNow'>
  readonly onConfirmationOpenChange?: (open: boolean) => void
  readonly onQueued?: (message: string) => void
}) {
  const [open, setOpen] = useState(false)
  const [notice, setNotice] = useState('')

  function setDialogOpen(next: boolean) {
    setOpen(next)
    onConfirmationOpenChange?.(next)
  }

  return (
    <>
      <Button
        variant="secondary"
        size="sm"
        onClick={() => {
          setNotice('')
          setDialogOpen(true)
        }}
      >
        Run script now
      </Button>
      {notice === '' ? null : (
        <p role="status" aria-live="polite" className="ui-text-secondary">
          {notice}
        </p>
      )}
      <RunScriptNowDialog
        open={open}
        portal={portal}
        devices={[{ id: deviceId, name: deviceName }]}
        client={client}
        onClose={() => setDialogOpen(false)}
        onQueued={(message) => {
          setNotice(message)
          onQueued?.(message)
        }}
      />
    </>
  )
}

/** Shows a Mac's script run history with failure filter and a Run now button. */
export function DeviceScriptRunsSection({
  deviceId,
  deviceName,
  canRun = true,
  client,
}: {
  readonly deviceId: string
  readonly deviceName: string
  readonly canRun?: boolean
  readonly client?: Pick<
    ManagedScriptsApiClient,
    'list' | 'runNow' | 'scriptRuns' | 'deviceRuns'
  > &
    Partial<Pick<ManagedScriptsApiClient, 'get'>>
}) {
  const [refreshToken, setRefreshToken] = useState(0)

  return (
    <ScriptRunsPanel
      scope={{ kind: 'device', deviceId }}
      client={client}
      canRun={canRun}
      heading="Managed scripts"
      refreshToken={refreshToken}
      actions={
        canRun ? (
          <RunScriptOnDeviceAction
            deviceId={deviceId}
            deviceName={deviceName}
            client={client}
            onQueued={() => setRefreshToken((value) => value + 1)}
          />
        ) : undefined
      }
    />
  )
}
