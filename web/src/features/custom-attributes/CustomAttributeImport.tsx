import { useRef, useState } from 'react'
import { Button, Dialog, Field } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { importCustomAttributeValues } from './custom-attributes-api'

// The CSV's wire value for an agent-reported device; the API contract keeps it.
const agentSubjectKind = 'endpoint'

export function CustomAttributeImport({ enabled }: { enabled: boolean }) {
  const [open, setOpen] = useState(false)
  const [file, setFile] = useState<File | null>(null)
  const [feedback, setFeedback] = useState('')
  const [saving, setSaving] = useState(false)
  const busy = useRef(false)
  const picker = useRef<HTMLInputElement>(null)

  const submit = async () => {
    if (!enabled || !file || busy.current) return
    busy.current = true
    setSaving(true)
    setFeedback('')
    try {
      await importCustomAttributeValues(await file.text())
      if (picker.current) picker.current.value = ''
      setFile(null)
      setFeedback('Values imported.')
    } catch (error) {
      setFeedback(
        error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 400
          ? 'Nothing was imported. Check the CSV header, unique target IDs, operations and value types.'
          : 'The import could not be confirmed. Check your access and the audit log before retrying.',
      )
    } finally {
      setSaving(false)
      busy.current = false
    }
  }

  return (
    <>
      <Button
        variant="secondary"
        disabled={!enabled}
        onClick={() => setOpen(true)}
      >
        Import values CSV
      </Button>
      <Dialog
        open={open}
        title="Import admin-set values"
        onClose={() => {
          if (busy.current) return
          setFile(null)
          setFeedback('')
          setOpen(false)
        }}
        actions={
          <Button
            disabled={!enabled || !file || saving}
            onClick={() => void submit()}
          >
            Import values
          </Button>
        }
      >
        <p>Use this header:</p>
        <code>subjectKind,deviceId,definitionId,operation,value</code>
        <p>
          Use <code>{agentSubjectKind}</code> for an agent device or{' '}
          <code>enrolment</code> for an MDM-only device. Enter the exact device
          and definition IDs. Use <code>set</code> with a typed value or{' '}
          <code>clear</code> with an empty value. Dates use RFC 3339. An invalid
          or duplicate row rejects the entire import.
        </p>
        <Field id="custom-attribute-import-file" label="Values CSV">
          <input
            ref={picker}
            id="custom-attribute-import-file"
            type="file"
            accept=".csv,text/csv"
            disabled={saving}
            onChange={(event) => {
              setFile(event.target.files?.item(0) ?? null)
              setFeedback('')
            }}
          />
        </Field>
        {feedback ? <p role="status">{feedback}</p> : null}
      </Dialog>
    </>
  )
}
