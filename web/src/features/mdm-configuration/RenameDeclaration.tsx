import { Input } from '@m7kni/ui'
import { useId, useState } from 'react'
import { Button, StatusWord } from '../../components'
import { renameFailure } from './builder-errors'
import { renameDeclaration } from './builder-save'

interface Outcome {
  readonly ok: boolean
  readonly text: string
}

// Edit mode renames a declaration in place through its own route. A rename is
// not a save: it makes no revision and does not depend on the form below it.
// Empty text clears the name; it is sent as an explicit empty name.
export function RenameDeclaration({
  declarationId,
  name,
}: {
  readonly declarationId: string
  readonly name: string | null
}) {
  const inputId = useId()
  const [stored, setStored] = useState(name ?? '')
  const [draft, setDraft] = useState(name ?? '')
  const [busy, setBusy] = useState(false)
  const [outcome, setOutcome] = useState<Outcome | null>(null)

  const rename = () => {
    setBusy(true)
    setOutcome(null)
    renameDeclaration(declarationId, draft)
      .then((result) => {
        setStored(result ?? '')
        setDraft(result ?? '')
        setOutcome({
          ok: true,
          text:
            result === null
              ? 'Name removed. No new revision was created.'
              : `Renamed to ${result}. No new revision was created.`,
        })
      })
      .catch((error: unknown) =>
        setOutcome({ ok: false, text: renameFailure(error) }),
      )
      .finally(() => setBusy(false))
  }

  return (
    <div className="grid gap-2 border-b border-border py-3 md:grid-cols-2">
      <div className="flex flex-col gap-1">
        <label className="font-medium" htmlFor={inputId}>
          Name
        </label>
        <span className="text-sm text-ink-muted">
          Shown in the console only. Renaming makes no new revision. Empty
          removes the name.
        </span>
      </div>
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            id={inputId}
            value={draft}
            disabled={busy}
            onChange={(event) => {
              setDraft(event.target.value)
              setOutcome(null)
            }}
          />
          <Button
            variant="secondary"
            disabled={busy || draft === stored}
            onClick={rename}
          >
            Rename
          </Button>
        </div>
        {outcome === null ? null : outcome.ok ? (
          <p role="status" className="m-0 text-sm">
            <StatusWord status="ok" /> {outcome.text}
          </p>
        ) : (
          <p role="alert" className="m-0 text-sm">
            <StatusWord status="fail" /> {outcome.text}
          </p>
        )}
      </div>
    </div>
  )
}
