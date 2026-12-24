import { useState } from 'react'
import { Table } from '../../components'

const absent = 'Not present'

function readDocument(encoded: string | null) {
  if (encoded === null) return { text: absent, valid: true, value: undefined }
  let text: string
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(
      Uint8Array.from(atob(encoded), (character) => character.charCodeAt(0)),
    )
  } catch {
    return { text: 'Document unavailable', valid: false }
  }
  try {
    const value: unknown = JSON.parse(text)
    return { text: JSON.stringify(value, null, 2), valid: true, value }
  } catch {
    return { text, valid: false }
  }
}

type FieldChange = { path: string; before: string; after: string }

function fields(value: unknown): Record<string, unknown> | undefined {
  if (value !== null && typeof value === 'object' && !Array.isArray(value))
    return value as Record<string, unknown>
}

function fieldChanges(
  before: unknown,
  after: unknown,
  path = '',
): FieldChange[] {
  const left = fields(before)
  const right = fields(after)
  if ((left || before === undefined) && (right || after === undefined)) {
    const keys = new Set([
      ...Object.keys(left ?? {}),
      ...Object.keys(right ?? {}),
    ])
    if (keys.size)
      return [...keys]
        .sort()
        .flatMap((key) =>
          fieldChanges(
            left && Object.hasOwn(left, key) ? left[key] : undefined,
            right && Object.hasOwn(right, key) ? right[key] : undefined,
            `${path}/${key.replaceAll('~', '~0').replaceAll('/', '~1')}`,
          ),
        )
  }
  // Arrays are field values. Show their order without implying that an item
  // that moved to another position was edited.
  const oldText = JSON.stringify(before) ?? absent
  const newText = JSON.stringify(after) ?? absent
  return oldText === newText
    ? []
    : [{ path: path || 'Document', before: oldText, after: newText }]
}

export function GitDocumentDiff({
  before,
  after,
  comparison = false,
  unchanged = false,
}: {
  before: string | null
  after: string | null
  comparison?: boolean
  unchanged?: boolean
}) {
  const [open, setOpen] = useState(false)
  const leftLabel = comparison ? 'Preprod' : 'Before'
  const rightLabel = comparison ? 'Prod' : 'After'
  const left = open ? readDocument(before) : undefined
  const right = open ? readDocument(after) : undefined
  const readable = left?.valid && right?.valid
  const changes =
    readable && !unchanged ? fieldChanges(left.value, right.value) : []

  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        {leftLabel} and {rightLabel.toLowerCase()}
      </summary>
      {left && right ? (
        <>
          {changes.length ? (
            <Table
              caption="Changed fields"
              density="dense"
              rows={changes}
              rowKey={(row) => row.path}
              columns={[
                {
                  key: 'path',
                  header: 'Field',
                  render: (row) => <code>{row.path}</code>,
                },
                {
                  key: 'before',
                  header: leftLabel,
                  render: (row) => <code>{row.before}</code>,
                },
                {
                  key: 'after',
                  header: rightLabel,
                  render: (row) => <code>{row.after}</code>,
                },
              ]}
            />
          ) : (
            <p>
              {readable ? 'No field changes.' : 'Field comparison unavailable.'}
            </p>
          )}
          <details>
            <summary>Full documents</summary>
            {[
              [leftLabel, left.text],
              [rightLabel, right.text],
            ].map(([label, value]) => (
              <div key={label}>
                <p>{label}</p>
                <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all">
                  <code>{value}</code>
                </pre>
              </div>
            ))}
          </details>
        </>
      ) : null}
    </details>
  )
}
