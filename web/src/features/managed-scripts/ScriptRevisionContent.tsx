import {
  parameterSourceLabel,
  type ManagedScriptRevision,
} from './managed-scripts-api'

export function ScriptRevisionContent({
  revision,
}: {
  readonly revision: ManagedScriptRevision
}) {
  return (
    <div
      style={{
        display: 'grid',
        gap: 'var(--space-3)',
        marginTop: 'var(--space-3)',
      }}
    >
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
    </div>
  )
}
