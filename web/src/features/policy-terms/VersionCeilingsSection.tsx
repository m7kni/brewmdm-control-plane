import { useMemo, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  Field,
  QueryBoundary,
  Table,
  type TableColumn,
} from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import { createPolicyTermsApi } from './policy-terms-api'
import {
  ceilingChanges,
  ceilingLines,
  ceilingScopeText,
  heldStateText,
  installedSpreadText,
  newestAvailableText,
  parseCeilingLines,
  type HeldPackage,
  type VersionCeiling,
  type VersionCeilingsPage,
} from './version-ceilings'

const columns: readonly TableColumn<HeldPackage, string>[] = [
  {
    key: 'package',
    header: 'Package',
    primary: true,
    render: (row) => (
      <>
        <code>{row.package.identity}</code> {row.package.kind}
      </>
    ),
  },
  {
    key: 'maximumVersion',
    header: 'Ceiling',
    render: (row) => <code>{row.maximumVersion}</code>,
  },
  {
    key: 'newestAvailable',
    header: 'Newest available',
    render: (row) => newestAvailableText(row),
  },
  {
    key: 'installed',
    header: 'Installed (devices)',
    render: (row) => installedSpreadText(row),
  },
  {
    key: 'devices',
    header: 'Ceiling evidence',
    render: (row) => heldStateText(row.devices),
  },
  {
    key: 'scope',
    header: 'Policy',
    render: (row) =>
      `${ceilingScopeText(row.scope)}, ${row.devices.advertisedSupport} of ${row.devices.covered} devices advertise support`,
  },
]

/** Version ceilings in force, with what inventory reports about each one. */
export function VersionCeilingsSection({
  refreshes = 0,
  onActivated,
}: {
  /** Counts the page's own refreshes, so one Refresh button reads both. */
  readonly refreshes?: number
  readonly onActivated: () => void
}) {
  const { hasCapability } = useCapabilities()
  const canManage = hasCapability('policy.activate')
  const api = useMemo(() => createPolicyTermsApi(), [])
  const { state, reload } = useConsoleQuery<VersionCeilingsPage>({
    key: `policy-version-ceilings:${refreshes}`,
    missing: 'Version ceilings',
    load: () => api.versionCeilings(),
  })
  return (
    <section
      className="flex flex-col gap-3"
      aria-labelledby="version-ceilings-heading"
    >
      <h2 id="version-ceilings-heading">Version ceilings</h2>
      <p>
        A ceiling sets the maximum version policy admits for one package. It
        never removes or downgrades a package. The table shows what inventory
        reported, not which devices applied the policy. Catalogue install
        evidence is for formulae not reported as installed; it does not show
        install requests.
      </p>
      <QueryBoundary
        state={state}
        subject="version ceilings"
        capability="conformance.read"
        empty={{ when: () => false, view: null }}
        onRetry={reload}
      >
        {(page) => (
          <div className="flex flex-col gap-3 [&>button]:self-start">
            {canManage ? (
              <CeilingEditor
                key={page.revision}
                page={page}
                onActivated={() => {
                  reload()
                  onActivated()
                }}
              />
            ) : null}
            <Table
              caption="Version ceilings"
              columns={columns}
              rows={page.items}
              rowKey={(row) =>
                `${row.scope.kind}:${row.scope.id ?? ''}:${row.package.kind}:${row.package.identity}`
              }
              empty="No version ceilings are listed for these policies."
            />
            {page.truncated ? (
              <p role="status">
                The list is longer than this page can show. Totals shown are
                complete for each listed package.
              </p>
            ) : null}
          </div>
        )}
      </QueryBoundary>
    </section>
  )
}

function CeilingEditor({
  page,
  onActivated,
}: {
  readonly page: VersionCeilingsPage
  readonly onActivated: () => void
}) {
  const api = useMemo(() => createPolicyTermsApi(), [])
  const [open, setOpen] = useState(false)
  const [text, setText] = useState(() => ceilingLines(page.ceilings))
  const [message, setMessage] = useState<string>()
  const [pending, setPending] = useState<readonly VersionCeiling[] | null>(null)
  const [busy, setBusy] = useState(false)
  function submit() {
    const parsed = parseCeilingLines(text)
    if (!parsed.ok) {
      setMessage(parsed.message)
      return
    }
    if (ceilingChanges(page.ceilings, parsed.ceilings).length === 0) {
      setMessage('No ceiling changes to activate.')
      return
    }
    setMessage(undefined)
    setOpen(false)
    setPending(parsed.ceilings)
  }
  async function activate() {
    if (pending === null || busy) return
    setBusy(true)
    try {
      await api.activateVersionCeilings(page.revision, pending)
      setPending(null)
      onActivated()
    } catch (error) {
      setPending(null)
      setMessage(
        [
          'Version ceilings could not be activated.',
          error instanceof ConsoleAPIError ? error.message : '',
          'Versions must be numbers separated by dots; a formula may end with a revision such as _1.',
        ]
          .filter(Boolean)
          .join(' '),
      )
      setOpen(true)
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <Button variant="outline" onClick={() => setOpen(true)}>
        Edit version ceilings
      </Button>
      <CreateDialog
        open={open}
        title="Edit version ceilings"
        description="One ceiling per line: package kind, package and maximum version. Delete a line to remove its ceiling."
        submitLabel="Sign and activate ceilings"
        error={message}
        onSubmit={submit}
        dirty={text !== ceilingLines(page.ceilings)}
        onClose={() => {
          setText(ceilingLines(page.ceilings))
          setMessage(undefined)
          setOpen(false)
        }}
      >
        <Field
          id="policy-version-ceilings"
          label="Fleet version ceilings"
          hint="Use numeric dotted versions. A ceiling does not admit a version it cannot compare."
        >
          <textarea
            value={text}
            onChange={(event) => setText(event.target.value)}
            placeholder="formula homebrew/core/example 1.2.3"
          />
        </Field>
      </CreateDialog>
      <ConfirmWithBlastRadius
        open={pending !== null}
        title="Confirm version ceilings"
        actionLabel="Sign and activate ceilings"
        object={{
          kind: 'Version ceilings',
          name: `Fleet baseline revision ${page.revision}`,
        }}
        blastRadius="all devices governed by the fleet baseline"
        impact={{
          kind: 'fleet-change',
          description:
            'This signs a new policy revision. It changes which versions can be installed or upgraded to; it does not start an install, upgrade, removal or downgrade. A device or group with its own Brewfile policy takes the fleet ceilings when that Brewfile is next activated.',
        }}
        busy={busy}
        onCancel={() => {
          setPending(null)
          setOpen(true)
        }}
        onConfirm={() => void activate()}
      >
        <ul>
          {pending === null
            ? null
            : ceilingChanges(page.ceilings, pending).map((change) => (
                <li key={change}>{change}</li>
              ))}
        </ul>
      </ConfirmWithBlastRadius>
    </>
  )
}
