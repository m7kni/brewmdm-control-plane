import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { NoFindings, sortFindings } = await server.ssrLoadModule(
  '/src/features/conformance/ConformancePage.tsx',
)
const { createConformanceApi } = await server.ssrLoadModule(
  '/src/features/conformance/conformance-api.ts',
)
const model = await server.ssrLoadModule(
  '/src/features/conformance/conformance-model.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

test.after(async () => {
  await server.close()
})

test('conformance findings use the controlled table sort without mutating the API page', () => {
  const findings = [
    finding('homebrew/core/zeta', '2026-08-25T10:00:00Z'),
    finding('homebrew/core/alpha', '2026-08-25T09:00:00Z'),
  ]
  const sorted = sortFindings(findings, {
    key: 'collectedAt',
    direction: 'ascending',
  })
  assert.deepEqual(
    sorted.map((item) => item.identity),
    ['homebrew/core/alpha', 'homebrew/core/zeta'],
  )
  assert.equal(findings[0].identity, 'homebrew/core/zeta')
})

test('conformance uninstall confirmation names its device and non-rollback effect', async () => {
  const page = await import('node:fs/promises').then((fs) =>
    fs.readFile(new URL('./ConformancePage.tsx', import.meta.url), 'utf8'),
  )
  assert.match(await page, /on device \$\{remediationTarget\.deviceId\}/)
  assert.match(await page, /cannot roll the package removal back/)
  assert.match(await page, /notUndone:/)
})

test('no findings reads as a result only once a device has been assessed', () => {
  const render = (assessed) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(NoFindings, { assessed, canReadFleet: true }),
      ),
    )
  assert.match(render(true), /No current observation conflicts/)
  const unassessed = render(false)
  assert.match(unassessed, /No device has been assessed/)
  assert.match(unassessed, /This is not a pass\./)
  assert.doesNotMatch(unassessed, /No current observation conflicts/)
})

test('findings filter by type and by package, tap, licence or device', () => {
  const items = [
    finding('homebrew/core/alpha', '2026-08-25T10:00:00Z'),
    {
      ...finding('acme/tools/beta', '2026-08-25T10:00:00Z'),
      deviceId: '44444444-4444-4444-8444-444444444444',
      tap: 'acme/tools',
      licenceExpression: 'GPL-3.0-only',
      finding: 'forbidden-licence',
    },
  ]
  const names = (kind, search) =>
    model
      .filterConformanceFindings(items, kind, search)
      .map((item) => item.identity)
  assert.deepEqual(names(null, ''), ['homebrew/core/alpha', 'acme/tools/beta'])
  assert.deepEqual(names('forbidden-licence', ''), ['acme/tools/beta'])
  assert.deepEqual(names(null, ' gpl-3 '), ['acme/tools/beta'])
  assert.deepEqual(names(null, '4444-4444'), ['acme/tools/beta'])
  assert.deepEqual(names('forbidden-package', 'beta'), [])
  assert.equal(
    model.conformanceFindingKind('forbidden-licence'),
    'forbidden-licence',
  )
  assert.equal(model.conformanceFindingKind('anything-else'), null)
})

test('a finding states the observed fact and never invents a missing one', () => {
  const evidence = (extra) =>
    model.conformanceEvidence({ ...finding('a', ''), ...extra })
  assert.equal(
    evidence({ finding: 'tap-not-allowed', tap: 'acme/tools' }),
    'Tap: acme/tools',
  )
  assert.equal(
    evidence({ finding: 'forbidden-licence', licenceExpression: 'GPL-3.0' }),
    'Licence: GPL-3.0',
  )
  assert.equal(
    evidence({ finding: 'licence-coverage-gap', licenceExpression: null }),
    'No licence observed',
  )
})

test('a formula and a cask of one name keep separate rows', () => {
  const item = finding('docker', '2026-08-25T10:00:00Z')
  assert.notEqual(
    model.conformanceRowKey(item),
    model.conformanceRowKey({ ...item, kind: 'cask' }),
  )
})

test('a created uninstall returns its operation, and an unreadable answer is not a failure', async () => {
  const remediate = (body) =>
    createConformanceApi({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () => Response.json(body, { status: 201 }),
      idempotencyKey: () => '55555555-5555-4555-8555-555555555555',
    }).remediate(finding('homebrew/core/alpha', '2026-08-25T10:00:00Z'))
  const operationId = '66666666-6666-4666-8666-666666666666'
  assert.equal(await remediate({ operation: { operationId } }), operationId)
  assert.equal(await remediate({ operation: {} }), null)
})

test('conformance preserves truncated results with assessed devices and rejects a malformed evidence row', async () => {
  const read = (body) =>
    createConformanceApi({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () => Response.json(body, { status: 200 }),
    }).conformance()
  const item = finding('homebrew/core/alpha', '2026-08-25T10:00:00Z')
  const evidence = {
    deviceId: item.deviceId,
    observationId: item.observationId,
    collectedAt: item.collectedAt,
    candidate: { kind: 'formula', identity: 'homebrew/core/beta' },
    closureComplete: true,
    result: {
      blocked: true,
      directViolations: [],
      closureViolations: [],
      coverageGaps: [],
    },
  }
  const page = {
    items: [item],
    candidateEvidence: [evidence],
    assessedDeviceIds: [item.deviceId],
    truncated: true,
  }
  assert.deepEqual(await read(page), page)
  await assert.rejects(
    read({
      ...page,
      candidateEvidence: [
        { ...evidence, result: { ...evidence.result, coverageGaps: null } },
      ],
    }),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

function finding(identity, collectedAt) {
  return {
    deviceId: '11111111-1111-4111-8111-111111111111',
    kind: 'formula',
    identity,
    tap: 'homebrew/core',
    licenceExpression: null,
    finding: 'forbidden-package',
    outcome: 'forbidden',
    observationId: '22222222-2222-4222-8222-222222222222',
    collectedAt,
    changeObservationId: '33333333-3333-4333-8333-333333333333',
  }
}
