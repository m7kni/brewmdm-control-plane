import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import catalogue from '../../../internal/httpapi/testdata/mdm-package-catalogue/catalogue.json' with { type: 'json' }
import detail from '../../../internal/httpapi/testdata/mdm-package-catalogue/item-detail.json' with { type: 'json' }
import statusPage from '../../../internal/httpapi/testdata/mdm-package-catalogue/assignment-status.json' with { type: 'json' }
import presetCapabilities from '../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import { OwnerApiError } from '../../src/admin-api'
import type { ConsoleCapability } from '../../src/auth-client'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'
import { ConsoleAPIError } from '../../src/lib/console-api-error'
import { createManagedScriptsApiClient } from '../../src/features/managed-scripts/managed-scripts-api'
import { PackageCataloguePage } from '../../src/features/mdm-package-catalogue/PackageCataloguePage'
import { createPackageCatalogueAPI } from '../../src/features/mdm-package-catalogue/package-catalogue-api'
import { PackageDeliverySection } from '../../src/features/mdm-package-delivery/PackageDeliverySection'
import { createPackageDeliveryAPI } from '../../src/features/mdm-package-delivery/package-delivery-api'

// The pages, their client and its parsers are the real ones. Only the transport and
// the script list are synthetic. The transport refuses a stale version as the
// server does. With view=mac the Mac's package section shows instead of the item page.
const parameters = new URLSearchParams(window.location.search)
const role = (parameters.get('role') ??
  'owner') as keyof typeof presetCapabilities
const refused = parameters.get('refused')
const base = '/api/v1/mdm/package-catalogue'
const itemId = detail.item.id
const itemPath = `${base}/items/${itemId}`
const enrolmentId = statusPage.targets[0].enrolmentId
const unnamedEnrolmentId = '88888888-8888-4888-8888-888888888888'
const stepId = '77777777-7777-4777-8777-777777777777'
const at = '2026-11-28T12:20:00Z'
let remainingOutputFailures = Number(parameters.get('outputFailures') ?? '0')

interface Choice {
  readonly scriptId: string
  readonly revision: number
}
const script = (id: string, name: string, latestRevision: number) => ({
  id,
  name,
  description: '',
  latestRevision,
  interpreter: 'zsh' as const,
  executionContext: 'root' as const,
  createdAt: at,
  archivedAt: null as string | null,
  assignments: 0,
  runs: 0,
  failedRuns: 0,
  latestRevisionApproved: false,
})
const library = [
  script('11111111-1111-4111-8111-111111111111', 'Quit the app', 2),
  script('33333333-3333-4333-8333-333333333333', 'Write the licence', 1),
  {
    ...script('55555555-5555-4555-8555-555555555555', 'Archived script', 1),
    archivedAt: at,
  },
]
const signedInUserScript = {
  ...script('66666666-6666-4666-8666-666666666666', 'Check preferences', 1),
  executionContext: 'signed-in-user' as const,
}
const scriptLibrary = {
  ...createManagedScriptsApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture',
  }),
  list: async () => ({
    items: [...(parameters.has('empty') ? [] : library), signedInUserScript],
  }),
}
let attached: Record<
  'preInstall' | 'postInstall' | 'uninstall',
  Choice | null
> = {
  preInstall:
    parameters.get('stale') === null
      ? null
      : { scriptId: library[0].id, revision: 1 },
  postInstall: null,
  uninstall:
    parameters.get('uninstall') === null
      ? null
      : { scriptId: library[1].id, revision: 1 },
}
const attachedScript = (choice: Choice | null) => {
  if (choice === null) return null
  const found = library.find(({ id }) => id === choice.scriptId)
  if (found === undefined) throw new Error('Unknown fixture script')
  return {
    scriptId: found.id,
    name: found.name,
    approvedRevision: choice.revision,
    latestRevision: found.latestRevision,
    state: choice.revision === found.latestRevision ? 'approved' : 'changed',
  }
}
const scripts = () => ({
  preInstall: attachedScript(attached.preInstall),
  postInstall: attachedScript(attached.postInstall),
  uninstall: attachedScript(attached.uninstall),
})
let retryable = true
const failedStep = () => ({
  id: stepId,
  stage: 'pre-install',
  scriptId: library[0].id,
  scriptRevision: 2,
  state: 'failed',
  exitCode: 1,
  queuedAt: at,
  endedAt: at,
  retryable,
})
const requests: string[] = []
const log = document.createElement('pre')
log.id = 'fixture-requests'
document.body.append(log)

const api = createPackageCatalogueAPI({
  read: async (path) => {
    switch (path) {
      case base:
        return catalogue
      case itemPath:
        return Object.values(attached).every((choice) => choice === null)
          ? detail
          : { ...detail, scripts: scripts() }
      case `${itemPath}/assignments`:
        return { items: [], truncated: false }
      case `${itemPath}/assignment-status`:
        return {
          ...statusPage,
          itemId,
          targets: statusPage.targets.map((target) => ({
            ...target,
            state: 'pre-install-failed',
            latestAttempt: null,
            desiredAttempts: 0,
            scripts: [failedStep()],
          })),
        }
      case `${itemPath}/mac-requests`:
        return {
          items: [
            {
              id: '99999999-9999-4999-8999-999999999999',
              kind: 'install',
              enrolmentId: statusPage.targets[0].enrolmentId,
              deviceName: 'Studio Mac',
              logicalName: null,
              modelName: 'Mac Studio',
              serialNumber: 'SYNTH-MAC-106',
              revisionId: detail.revisions[0].id,
              targetVersion: '1.2.3',
              selfService: true,
              state: 'script-failed',
              requestedAt: at,
              endedAt: at,
              scripts: [{ ...failedStep(), retryable: false }],
            },
            {
              id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
              kind: 'uninstall',
              enrolmentId: unnamedEnrolmentId,
              deviceName: null,
              logicalName: null,
              modelName: null,
              serialNumber: null,
              revisionId: detail.revisions[0].id,
              targetVersion: '1.2.3',
              selfService: false,
              state: 'waiting',
              requestedAt: at,
              endedAt: null,
              scripts: [],
            },
          ],
        }
      case `${itemPath}/script-steps/${stepId}/output`:
        if (remainingOutputFailures > 0) {
          remainingOutputFailures -= 1
          throw new OwnerApiError(503)
        }
        return {
          stepId,
          outcome: 'exited',
          exitCode: 1,
          signal: null,
          startedAt: at,
          finishedAt: at,
          stdout: { text: 'Checking the app', truncated: false },
          stderr: { text: 'The app is still open', truncated: true },
        }
      default:
        throw new OwnerApiError(503)
    }
  },
  readBlob: async () => {
    throw new OwnerApiError(503)
  },
  multipart: async () => {
    throw new OwnerApiError(503)
  },
  upload: async () => {
    throw new OwnerApiError(503)
  },
  submit: async (path, body) => {
    requests.push(`${path.slice(base.length)} ${JSON.stringify(body)}`)
    log.textContent = requests.join('\n')
    if (path === `${itemPath}/script-steps/${stepId}/retry`) {
      retryable = false
      return { reset: true }
    }
    if (refused !== null)
      throw new OwnerApiError(
        409,
        ConsoleAPIError.fromHTTPStatus(409, { code: refused }),
      )
    if (path === `${itemPath}/uninstall`)
      return {
        id: '99999999-9999-4999-8999-999999999999',
        kind: 'uninstall',
        enrolmentId,
        revisionId: detail.revisions[0].id,
        targetVersion: '1.2.3',
        selfService: false,
        state: 'waiting-for-script',
        requestedAt: at,
        endedAt: null,
        scripts: [],
      }
    if (path !== `${itemPath}/scripts`) throw new OwnerApiError(503)
    attached = body as typeof attached
    return scripts()
  },
})

const unavailable = async () => {
  throw new OwnerApiError(503)
}
const deliveries = createPackageDeliveryAPI({
  read: async () => ({ enrolmentId, items: [], truncated: false }),
  submit: unavailable,
})

createRoot(document.getElementById('root')!).render(
  <MemoryRouter>
    <CapabilityProvider
      role={role}
      ownerAuthority={role === 'owner'}
      sessionIdentity={{}}
      capabilities={
        presetCapabilities[role].filter(
          (capability) =>
            !parameters.has('noScriptRead') || capability !== 'scripts.run',
        ) as readonly ConsoleCapability[]
      }
    >
      {parameters.get('view') === 'mac' ? (
        <PackageDeliverySection
          enrolmentId={enrolmentId}
          deviceName="Studio Mac"
          api={deliveries}
          catalogue={api}
          runtimeSettings={{ read: unavailable }}
        />
      ) : (
        <PackageCataloguePage api={api} scriptLibrary={scriptLibrary} />
      )}
    </CapabilityProvider>
  </MemoryRouter>,
)
