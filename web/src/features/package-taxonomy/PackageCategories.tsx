import { useMemo, useState } from 'react'
import { useCapability } from '../../auth/CapabilityContext'
import { Badge, Button, Field, Panel, QueryBoundary } from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createPackageTaxonomyApi,
  type PackageTaxonomyRecord,
} from './package-taxonomy-api'

// parseCategoryInput turns the editor's comma or space separated text into a
// sorted, de-duplicated tag list. The server remains the validator of the
// tag grammar; this only trims, lowercases and drops empties.
export function parseCategoryInput(text: string): readonly string[] {
  return [
    ...new Set(
      text
        .split(/[\s,]+/)
        .map((item) => item.trim().toLowerCase())
        .filter((item) => item !== ''),
    ),
  ].sort()
}

// PackageCategories shows whether a package's categories are automatic or an
// operator's correction, and offers the edit control only to a session that
// holds fleet.metadata.manage. The server re-checks the capability on write.
export function PackageCategories({
  kind,
  identity,
}: {
  readonly kind: 'formula' | 'cask'
  readonly identity: string
}) {
  const api = useMemo(() => createPackageTaxonomyApi(), [])
  const canEdit = useCapability('fleet.metadata.manage')
  const query = useConsoleQuery<PackageTaxonomyRecord | null>({
    key: `package-categories:${kind}:${identity}`,
    load: () => api.record(kind, identity),
    missing: 'The package categories',
    count: (record) => (record === null ? 0 : 1),
  })
  return (
    <Panel>
      <h2>Categories</h2>
      <QueryBoundary
        state={query.state}
        subject="package categories"
        capability="fleet.read"
        onRetry={query.reload}
        empty={{
          when: (record) => record === null,
          view: <p>No category record is available for this package.</p>,
        }}
      >
        {(record) =>
          record === null ? null : (
            <CategoryEditor
              record={record}
              canEdit={canEdit}
              onSave={async (tags) => {
                await api.setOverride(kind, identity, tags)
                query.reload()
              }}
              onReset={async () => {
                await api.clearOverride(kind, identity)
                query.reload()
              }}
            />
          )
        }
      </QueryBoundary>
    </Panel>
  )
}

function CategoryEditor({
  record,
  canEdit,
  onSave,
  onReset,
}: {
  readonly record: PackageTaxonomyRecord
  readonly canEdit: boolean
  readonly onSave: (tags: readonly string[]) => Promise<void>
  readonly onReset: () => Promise<void>
}) {
  const [editing, setEditing] = useState(false)
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  const run = async (action: () => Promise<void>) => {
    setBusy(true)
    setFailure(null)
    try {
      await action()
      setEditing(false)
    } catch (error) {
      setFailure(
        error instanceof Error && error.message !== ''
          ? error.message
          : 'The change was not saved.',
      )
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="package-categories">
      <p>
        <Badge tone={record.overridden ? 'warn' : 'neutral'} dot>
          {record.overridden
            ? 'Categories: corrected'
            : 'Categories: automatic'}
        </Badge>
      </p>
      <ul aria-label="Package categories">
        {record.tags.length === 0 ? (
          <li>No categories</li>
        ) : (
          record.tags.map((tag) => <li key={tag}>{tag}</li>)
        )}
      </ul>
      {record.overridden ? (
        <p className="ui-text-muted">
          Automatic categories: {record.automaticTags.join(', ') || 'none'}
        </p>
      ) : null}
      {canEdit && !editing ? (
        <Button
          variant="secondary"
          onClick={() => {
            setText(record.tags.join(', '))
            setFailure(null)
            setEditing(true)
          }}
        >
          Edit categories
        </Button>
      ) : null}
      {canEdit && editing ? (
        <form
          onSubmit={(event) => {
            event.preventDefault()
            void run(() => onSave(parseCategoryInput(text)))
          }}
        >
          <Field id="package-categories-input" label="Categories">
            <input
              id="package-categories-input"
              value={text}
              onChange={(event) => setText(event.currentTarget.value)}
            />
          </Field>
          <Button type="submit" disabled={busy}>
            Save categories
          </Button>
          {record.overridden ? (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => void run(onReset)}
            >
              Use automatic categories
            </Button>
          ) : null}
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => setEditing(false)}
          >
            Cancel
          </Button>
          {failure === null ? null : (
            <p className="ui-text-danger" role="alert">
              {failure}
            </p>
          )}
        </form>
      ) : null}
    </div>
  )
}
