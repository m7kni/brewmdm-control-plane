import { Badge } from '../../components'
import type { ManagedScriptStream } from './managed-scripts-api'

/** One output stream of a script run. */
export function StreamBlock({
  label,
  stream,
}: {
  readonly label: string
  readonly stream: ManagedScriptStream | null
}) {
  return (
    <section
      aria-label={label}
      style={{ display: 'grid', gap: 'var(--space-2)' }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 'var(--space-2)',
        }}
      >
        <strong>{label}</strong>
        {stream?.truncated ? <Badge tone="warn">Truncated at cap</Badge> : null}
      </div>
      {stream === null ? (
        <p className="ui-text-secondary">
          No output was captured for this outcome.
        </p>
      ) : stream.text === '' ? (
        <p className="ui-text-secondary">Empty.</p>
      ) : (
        <pre
          style={{
            margin: 0,
            padding: 'var(--space-3)',
            overflowX: 'auto',
            borderRadius: 'var(--radius-md)',
            border: 'var(--border-width) solid var(--color-border)',
            background: 'var(--surface-inset)',
            fontFamily: 'var(--font-mono)',
            fontSize: 'var(--text-xs)',
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-word',
          }}
        >
          {stream.text}
        </pre>
      )}
    </section>
  )
}
