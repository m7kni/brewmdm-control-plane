import { Timestamp } from '../../components/timestamp'
import { Input } from '@m7kni/ui'
import { useState } from 'react'
import limits from '../../../../api/fleet-config-limits.v1.json' with { type: 'json' }
import { Button, Field, Panel, Table } from '../../components'
import { readCSRFCookie } from '../../lib/session-elevation'

const kinds = {
  ADEProfile: 'ADE profile',
  DynamicGroup: 'Dynamic group',
  StaticGroup: 'Static group',
  MDMProfile: 'Uploaded profile',
  MDMEditorProfile: 'Profile editor policy',
} as const
const states = {
  present: 'Present',
  absent: 'Explicitly absent',
  'not-listed': 'Not listed',
} as const
const differences = {
  same: 'Same',
  different: 'Different',
  'preprod-only': 'Only in preprod',
  'prod-only': 'Only in prod',
} as const

type Row = {
  kind: keyof typeof kinds
  key: string
  preprod: keyof typeof states
  prod: keyof typeof states
  comparison: keyof typeof differences
}
type Comparison = {
  sourceRevision: string
  comparedAt: string
  resources: Row[]
}
type View = { result?: Comparison; error?: string }
type ExportFile = Pick<File, 'size' | 'text'>

export async function compareExports(
  preprod: ExportFile,
  prod: ExportFile,
  cookie: string,
  send: typeof fetch,
): Promise<View> {
  const csrf = readCSRFCookie(cookie)
  const denied = { error: 'Sign in with fleet planning permission to compare.' }
  if (!csrf) return denied
  const tooLarge = {
    error:
      'These exports are too large to compare together. Export a narrower scope.',
  }
  if (preprod.size + prod.size > limits.transportBytes) return tooLarge
  try {
    const [preprodJSON, prodJSON] = await Promise.all([
      preprod.text(),
      prod.text(),
    ])
    const body = JSON.stringify({ preprod: preprodJSON, prod: prodJSON })
    if (new Blob([body]).size > limits.transportBytes) return tooLarge
    const response = await send('/api/v1/fleet-config/plan', {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body,
    })
    if (response.status === 401 || response.status === 403) return denied
    if (response.status === 400) {
      const failure: { error?: unknown; cause?: unknown } | null =
        await response.json().catch(() => null)
      // Only this bounded, selector-only cause is suitable for display.
      if (
        failure?.error === 'invalid-request' &&
        typeof failure.cause === 'string' &&
        failure.cause.length <= limits.generalStringUtf8Bytes &&
        /^Export scopes differ\. Preprod: [A-Za-z0-9 (),-]+; prod: [A-Za-z0-9 (),-]+\. Choose exports with the same scope\.$/u.test(
          failure.cause,
        )
      )
        return { error: failure.cause }
      return {
        error:
          'Choose two valid fleet exports that record the same Git revision.',
      }
    }
    if (!response.ok)
      return {
        error:
          response.status === 429
            ? 'Too many comparisons. Wait before trying again.'
            : 'Could not compare the exports. Try again.',
      }
    const result: Comparison = await response.json()
    if (
      typeof result.sourceRevision !== 'string' ||
      typeof result.comparedAt !== 'string' ||
      !Array.isArray(result.resources) ||
      result.resources.some(
        (row) =>
          !row ||
          typeof row.key !== 'string' ||
          !Object.hasOwn(kinds, row.kind) ||
          !Object.hasOwn(states, row.preprod) ||
          !Object.hasOwn(states, row.prod) ||
          !Object.hasOwn(differences, row.comparison),
      )
    )
      return { error: 'Could not read the comparison. Try again.' }
    return { result }
  } catch {
    return { error: 'Could not compare the exports. Try again.' }
  }
}

export function ExportComparisonResult({ result, error }: View) {
  if (error) return <p role="alert">{error}</p>
  if (!result) return null
  return (
    <>
      <p role="status">
        Recorded Git revision{' '}
        <code className="break-all">{result.sourceRevision}</code>
        {' · '}Compared{' '}
        <Timestamp
          preserveWireTime
          value={{ kind: 'rfc3339', value: result.comparedAt }}
        />
      </p>
      {result.resources.length > 0 ? (
        <Table
          caption="Preprod and prod exports"
          rowKey={(row) => `${row.kind}:${row.key}`}
          rows={result.resources}
          columns={[
            { key: 'kind', header: 'Kind', render: (row) => kinds[row.kind] },
            {
              key: 'key',
              header: 'Resource key',
              primary: true,
              render: (row) => <code className="break-all">{row.key}</code>,
            },
            {
              key: 'preprod',
              header: 'Preprod',
              render: (row) => states[row.preprod],
            },
            { key: 'prod', header: 'Prod', render: (row) => states[row.prod] },
            {
              key: 'comparison',
              header: 'Comparison',
              render: (row) => differences[row.comparison],
            },
          ]}
        />
      ) : (
        <p>
          No ADE profiles, device groups or configuration profiles in either
          export.
        </p>
      )}
    </>
  )
}

export function ExportComparison() {
  const [preprod, setPreprod] = useState<File>()
  const [prod, setProd] = useState<File>()
  const [view, setView] = useState<View>({})
  const [busy, setBusy] = useState(false)
  async function compare() {
    if (!preprod || !prod || busy) return
    setBusy(true)
    setView({})
    try {
      setView(await compareExports(preprod, prod, document.cookie, fetch))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Panel>
      <h2 className="ui-panel__title">Compare Git exports</h2>
      <p>
        From your local checkout, choose the Preprod and Prod JSON files saved
        from the fleet configuration export API. Both must record the same Git
        revision and cover the same scope. This compares the files only. It does
        not contact Git or change either environment.
      </p>
      <p>
        Compares ADE profiles, device groups and configuration profiles with
        their recorded assignments. Resources match by kind and key, not by
        name. A missing resource does not mean delete, and masked values cannot
        be compared.
      </p>
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(event) => {
          event.preventDefault()
          void compare()
        }}
      >
        <Field id="git-preprod-export" label="Preprod export">
          <Input
            type="file"
            accept=".json,application/json"
            required
            disabled={busy}
            onChange={(event) => {
              setPreprod(event.currentTarget.files?.[0])
              setView({})
            }}
          />
        </Field>
        <Field id="git-prod-export" label="Prod export">
          <Input
            type="file"
            accept=".json,application/json"
            required
            disabled={busy}
            onChange={(event) => {
              setProd(event.currentTarget.files?.[0])
              setView({})
            }}
          />
        </Field>
        <Button type="submit" disabled={busy || !preprod || !prod}>
          {busy ? 'Comparing…' : 'Compare exports'}
        </Button>
      </form>
      <ExportComparisonResult {...view} />
    </Panel>
  )
}
