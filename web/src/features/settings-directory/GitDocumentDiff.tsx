import { useMemo, useState } from 'react'
import { Table } from '../../components'

const absent = 'Not present'
const decoder = new TextDecoder('utf-8', { fatal: true })

function readDocument(encoded: string | null) {
  if (encoded === null) return { text: absent, valid: true, value: undefined }
  let text: string
  try {
    const binary = atob(encoded)
    const bytes = new Uint8Array(binary.length)
    for (let index = 0; index < binary.length; index++)
      bytes[index] = binary.charCodeAt(index)
    text = decoder.decode(bytes)
  } catch {
    return { text: 'Document unavailable', valid: false }
  }
  try {
    const value: unknown = JSON.parse(text)
    return { text, valid: true, value }
  } catch {
    return { text, valid: false }
  }
}

type FieldChange = { path: string; before: string; after: string }

function fields(value: unknown): Record<string, unknown> | undefined {
  if (value !== null && typeof value === 'object' && !Array.isArray(value))
    return value as Record<string, unknown>
}

function sameArray(before: unknown[], after: unknown[]) {
  return (
    before.length === after.length &&
    before.every(
      (item, index) =>
        item === after[index] ||
        (item !== null &&
          typeof item === 'object' &&
          JSON.stringify(item) === JSON.stringify(after[index])),
    )
  )
}

function visitChanges(
  before: unknown,
  after: unknown,
  visit: (path: string[], before: unknown, after: unknown) => void,
  path: string[] = [],
) {
  if (before === after) return
  const left = fields(before)
  const right = fields(after)
  if ((left || before === undefined) && (right || after === undefined)) {
    const keys = new Set([
      ...Object.keys(left ?? {}),
      ...Object.keys(right ?? {}),
    ])
    if (keys.size) {
      for (const key of [...keys].sort())
        visitChanges(
          left && Object.hasOwn(left, key) ? left[key] : undefined,
          right && Object.hasOwn(right, key) ? right[key] : undefined,
          visit,
          [...path, key],
        )
      return
    }
  }
  // An array is one field. Compare its ordered contents without formatting
  // the whole array for each collapsed row.
  if (Array.isArray(before) && Array.isArray(after) && sameArray(before, after))
    return
  visit(path, before, after)
}

function changeSummary(
  before: string | null,
  after: string | null,
  action?: string,
) {
  if (action === 'noop' || action === 'unmanaged')
    return 'No planned field changes.'
  const left = readDocument(before)
  const right = before === after ? left : readDocument(after)
  if (!left.valid || !right.valid) return 'Field comparison unavailable.'
  const names: string[] = []
  let count = 0
  visitChanges(left.value, right.value, (path) => {
    count++
    if (names.length < 3) {
      const name = path[0] === 'spec' && path.length > 1 ? path.slice(1) : path
      names.push(name.join('.') || 'document')
    }
  })
  if (count === 0)
    return action === 'update'
      ? 'No visible fields differ. A masked value may have changed.'
      : 'No visible fields differ.'
  const more = count > names.length ? ` and ${count - names.length} more` : ''
  return `${count} ${count === 1 ? 'field' : 'fields'} changed (${names.join(', ')}${more})`
}

function documentText(document: ReturnType<typeof readDocument>) {
  return document.valid
    ? (JSON.stringify(document.value, null, 2) ?? absent)
    : document.text
}

export function GitDocumentDiff({
  before,
  after,
  comparison = false,
  action,
}: {
  before: string | null
  after: string | null
  comparison?: boolean
  action?: string
}) {
  const [open, setOpen] = useState(false)
  const summary = useMemo(
    () => changeSummary(before, after, action),
    [before, after, action],
  )
  const leftLabel = comparison ? 'Preprod' : 'Before'
  const rightLabel = comparison ? 'Prod' : 'After'
  const left = open ? readDocument(before) : undefined
  const right = before === after ? left : open ? readDocument(after) : undefined
  const changes: FieldChange[] = []
  if (
    left?.valid &&
    right?.valid &&
    action !== 'noop' &&
    action !== 'unmanaged'
  )
    visitChanges(left.value, right.value, (path, previous, next) => {
      changes.push({
        path: path.length
          ? `/${path.map((key) => key.replaceAll('~', '~0').replaceAll('/', '~1')).join('/')}`
          : 'Document',
        before: JSON.stringify(previous) ?? absent,
        after: JSON.stringify(next) ?? absent,
      })
    })

  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        <span>
          {leftLabel} and {rightLabel.toLowerCase()}
        </span>
        {' · '}
        <span>{summary}</span>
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
          ) : null}
          <details>
            <summary>Full documents</summary>
            {[
              [leftLabel, documentText(left)],
              [rightLabel, documentText(right)],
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
