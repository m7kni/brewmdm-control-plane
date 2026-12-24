import { useState } from 'react'
import { Button } from '../../components'

/** An action that says what it costs and asks once more before it runs. */
export function ConfirmedAction({
  label,
  confirm,
  consequence,
  busy,
  onConfirm,
}: {
  label: string
  confirm: string
  consequence: string
  busy: boolean
  onConfirm: () => void
}) {
  const [confirming, setConfirming] = useState(false)
  if (!confirming)
    return (
      <Button
        variant="secondary"
        disabled={busy}
        onClick={() => setConfirming(true)}
      >
        {label}
      </Button>
    )
  return (
    <>
      <p className="m-0 basis-full">{consequence}</p>
      <Button disabled={busy} onClick={onConfirm}>
        {confirm}
      </Button>
      <Button
        variant="secondary"
        disabled={busy}
        onClick={() => setConfirming(false)}
      >
        Cancel
      </Button>
    </>
  )
}
