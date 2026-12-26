import { useMemo, useState } from 'react'
import { Button, Table } from '../../components'
import {
  diffRevisionSettings,
  diffScriptLines,
  type DiffLineKind,
  type RevisionSettingChange,
} from './line-diff'
import {
  parameterSourceLabel,
  type ManagedScriptRevision,
} from './managed-scripts-api'

function lineStyle(kind: DiffLineKind) {
  if (kind === 'added') {
    return {
      background: 'var(--color-success-light)',
      color: 'var(--color-ink)',
    }
  }
  if (kind === 'removed') {
    return {
      background: 'var(--color-ember-light)',
      color: 'var(--color-ink)',
    }
  }
  return undefined
}

function linePrefix(kind: DiffLineKind): string {
  switch (kind) {
    case 'added':
      return '+ '
    case 'removed':
      return '- '
    case 'context':
      return '  '
  }
}

export function ScriptRevisionContent({
  revision,
  previousRevision,
}: {
  readonly revision: ManagedScriptRevision
  readonly previousRevision?: ManagedScriptRevision
}) {
  const [comparing, setComparing] = useState(false)
  const hasBody = revision.body !== undefined && revision.body !== ''
  const canCompare =
    previousRevision !== undefined &&
    hasBody &&
    previousRevision.body !== undefined &&
    previousRevision.body !== ''
  const showDiff = comparing && canCompare
  const settingChanges = useMemo(
    () =>
      showDiff && previousRevision !== undefined
        ? diffRevisionSettings(previousRevision, revision)
        : ([] as readonly RevisionSettingChange[]),
    [previousRevision, revision, showDiff],
  )
  const lineHunks = useMemo(
    () =>
      showDiff &&
      previousRevision?.body !== undefined &&
      revision.body !== undefined
        ? diffScriptLines(previousRevision.body, revision.body)
        : [],
    [previousRevision, revision.body, showDiff],
  )

  return (
    <div
      style={{
        display: 'grid',
        gap: 'var(--space-3)',
        marginTop: 'var(--space-3)',
      }}
    >
      {!canCompare ? null : (
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 'var(--space-2)',
          }}
        >
          <span className="ui-text-secondary">
            {showDiff
              ? `Comparing r${revision.revision} against r${previousRevision.revision}`
              : `Full r${revision.revision} revision`}
          </span>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => setComparing((current) => !current)}
          >
            {showDiff
              ? 'Show full revision'
              : `Compare with r${previousRevision.revision}`}
          </Button>
        </div>
      )}

      {showDiff ? (
        <div style={{ display: 'grid', gap: 'var(--space-3)' }}>
          <div>
            <strong>Changed settings</strong>
            {settingChanges.length === 0 ? (
              <p className="ui-text-secondary" style={{ margin: 0 }}>
                No settings changed from r{previousRevision.revision}.
              </p>
            ) : (
              <Table<RevisionSettingChange>
                caption={`Changed settings from r${previousRevision.revision} to r${revision.revision}`}
                density="dense"
                rows={settingChanges}
                rowKey={(row) => row.field}
                columns={[
                  {
                    key: 'field',
                    header: 'Setting',
                    primary: true,
                    render: (row) => row.field,
                  },
                  {
                    key: 'before',
                    header: `r${previousRevision.revision}`,
                    render: (row) => <code>{row.before}</code>,
                  },
                  {
                    key: 'after',
                    header: `r${revision.revision}`,
                    render: (row) => <code>{row.after}</code>,
                  },
                ]}
              />
            )}
          </div>

          <div style={{ display: 'grid', gap: 'var(--space-2)' }}>
            <strong>Changed script lines</strong>
            {previousRevision.body === revision.body ? (
              <p className="ui-text-secondary" style={{ margin: 0 }}>
                No script lines changed from r{previousRevision.revision}.
              </p>
            ) : lineHunks.length === 0 ? (
              <p className="ui-text-secondary" style={{ margin: 0 }}>
                Only line endings changed from r{previousRevision.revision}.
              </p>
            ) : (
              <div
                style={{
                  display: 'grid',
                  gap: 'var(--space-2)',
                }}
              >
                {lineHunks.map((hunk) => (
                  <pre
                    key={`${hunk.oldStart}:${hunk.newStart}`}
                    style={{
                      margin: 0,
                      padding: 'var(--space-3)',
                      overflowX: 'auto',
                      borderRadius: 'var(--radius-md)',
                      background: 'var(--surface-inset)',
                      fontFamily: 'var(--font-mono)',
                      fontSize: 'var(--text-xs)',
                      whiteSpace: 'pre-wrap',
                      wordBreak: 'break-word',
                    }}
                  >
                    <div className="ui-text-secondary">
                      {`@@ -${hunk.oldStart},${hunk.oldCount} +${hunk.newStart},${hunk.newCount} @@`}
                    </div>
                    {hunk.lines.map((line, index) => (
                      <div
                        key={index}
                        data-diff-kind={line.kind}
                        style={lineStyle(line.kind)}
                      >
                        {`${linePrefix(line.kind)}${line.text}`}
                      </div>
                    ))}
                  </pre>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : (
        <>
          {revision.parameters.length > 0 ? (
            <div>
              <strong>Parameters</strong>
              <ul style={{ margin: 0 }}>
                {revision.parameters.map((parameter) => (
                  <li key={parameter.name}>
                    <code>{parameter.name}</code> ={' '}
                    {parameter.source === undefined ? (
                      <code>{parameter.value}</code>
                    ) : (
                      `${parameterSourceLabel(parameter.source)}, filled in for each Mac`
                    )}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {hasBody ? (
            <pre
              style={{
                margin: 0,
                padding: 'var(--space-3)',
                overflowX: 'auto',
                borderRadius: 'var(--radius-md)',
                background: 'var(--surface-inset)',
                fontFamily: 'var(--font-mono)',
                fontSize: 'var(--text-xs)',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
              }}
            >
              {revision.body}
            </pre>
          ) : null}
        </>
      )}
    </div>
  )
}
