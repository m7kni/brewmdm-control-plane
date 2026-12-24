import { useState } from 'react'
import { useNavigate } from 'react-router'
import { Button, Dialog } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { archiveConfiguration, type LibraryItem } from './builder-client'
import { displayName } from './library-presentation'

export function ConfigurationArchive({
  item,
  assigned,
}: {
  readonly item: LibraryItem
  readonly assigned: boolean
}) {
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState('')
  async function archive() {
    setPending(true)
    setFailure('')
    try {
      await archiveConfiguration(item)
      void navigate('/library', { replace: true })
    } catch (error) {
      const code =
        error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
          ? error.cause.code
          : null
      setFailure(
        code === 'configuration-in-use'
          ? 'This configuration is still in use. Withdraw all targets, remove any remaining references, and wait for pending removal before trying again.'
          : 'The server did not confirm archiving. Reload the library to check the current state.',
      )
    } finally {
      setPending(false)
    }
  }
  if (assigned)
    return (
      <p className="m-0 text-sm">
        Withdraw from all targets, then archive this configuration.
      </p>
    )
  if (item.targets.withdrawing > 0)
    return (
      <p className="m-0 text-sm">
        Device removal is pending. Reload the page to check whether it has
        finished.
      </p>
    )
  return (
    <>
      <Button
        variant="destructive"
        onClick={() => {
          setFailure('')
          setOpen(true)
        }}
      >
        Archive configuration
      </Button>
      <Dialog
        open={open}
        title="Archive configuration"
        portal
        onClose={() => {
          if (!pending) setOpen(false)
        }}
        actions={
          <>
            <Button
              variant="secondary"
              disabled={pending}
              onClick={() => setOpen(false)}
            >
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={pending}
              onClick={() => void archive()}
            >
              {pending ? 'Archiving…' : 'Confirm archive'}
            </Button>
          </>
        }
      >
        <p>
          Archive {displayName(item)}? It will leave the library and assignment
          lists. Revisions and audit history are kept.
        </p>
        {failure ? <p role="alert">{failure}</p> : null}
      </Dialog>
    </>
  )
}
