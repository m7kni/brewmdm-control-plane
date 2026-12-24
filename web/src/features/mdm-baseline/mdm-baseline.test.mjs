import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/mdm-baseline/mdm-baseline-api.ts',
)
const page = await server.ssrLoadModule(
  '/src/features/mdm-baseline/MDMBaselinePage.tsx',
)
test.after(async () => {
  await server.close()
})

const summary = {
  revision: 2,
  values: 1,
  grants: 0,
  createdAt: '2026-10-30T10:00:00Z',
}

async function withFetch(handler, run) {
  const originalDocument = globalThis.document
  const originalFetch = globalThis.fetch
  const calls = []
  globalThis.document = { cookie: '__Host-brewmdm-csrf=synthetic-csrf' }
  globalThis.fetch = async (path, init) => {
    calls.push({ path, init })
    return handler(path, init)
  }
  try {
    await run(calls)
  } finally {
    globalThis.document = originalDocument
    globalThis.fetch = originalFetch
  }
}

test('a binding summary that grows a value field is refused', async () => {
  assert.deepEqual(api.parseBindingSummary(summary), summary)
  assert.throws(() =>
    api.parseBindingSummary({ ...summary, value: 'BINDING-CANARY-unit' }),
  )
  assert.throws(() => api.parseBindingSummary({ ...summary, revision: 0 }))
  await withFetch(
    async () =>
      Response.json({
        format: 'brewmdm.macos-baseline.bindings.v1',
        revisions: [{ ...summary, values: [{ value: 'x' }] }],
      }),
    async () => {
      await assert.rejects(api.latestBindingRevision())
    },
  )
})

test('the save is a CSRF-bearing PUT of the entered binding and returns the value-free summary', async () => {
  await withFetch(
    async () => Response.json(summary),
    async (calls) => {
      const input = {
        values: [
          { row: 'laptop/firewall', placeholder: '<tenant-value>', value: 'v' },
        ],
        pppc: [],
      }
      assert.deepEqual(await api.saveBinding(input), summary)
      assert.equal(calls[0].path, '/api/v1/mdm/baseline/bindings')
      assert.equal(calls[0].init.method, 'PUT')
      const headers = new Headers(calls[0].init.headers)
      assert.equal(headers.get('X-CSRF-Token'), 'synthetic-csrf')
      assert.equal(headers.get('Content-Type'), 'application/json')
      assert.equal(headers.get('Idempotency-Key'), null)
      assert.deepEqual(JSON.parse(calls[0].init.body), input)
    },
  )
})

test('the latest revision follows strictly increasing cursors', async () => {
  const pages = {
    '/api/v1/mdm/baseline/bindings': {
      format: 'brewmdm.macos-baseline.bindings.v1',
      revisions: [{ ...summary, revision: 1 }],
      nextCursor: 1,
    },
    '/api/v1/mdm/baseline/bindings?cursor=1': {
      format: 'brewmdm.macos-baseline.bindings.v1',
      revisions: [summary],
    },
  }
  await withFetch(
    async (path) => Response.json(pages[path]),
    async () => {
      assert.equal((await api.latestBindingRevision()).revision, 2)
    },
  )
  await withFetch(
    async () =>
      Response.json({
        format: 'brewmdm.macos-baseline.bindings.v1',
        revisions: [],
      }),
    async () => {
      assert.equal(await api.latestBindingRevision(), null)
    },
  )
  pages['/api/v1/mdm/baseline/bindings?cursor=1'].nextCursor = 1
  await withFetch(
    async (path) => Response.json(pages[path]),
    async () => {
      await assert.rejects(api.latestBindingRevision())
    },
  )
})

const noReceiver = {
  receiverIdentifier: '',
  receiverIdentifierType: '',
  receiverCodeRequirement: '',
}

test('the form drops wholly empty rows and otherwise sends exactly what was entered', () => {
  assert.deepEqual(
    page.bindingInputFrom(
      [
        { row: '', placeholder: '<bundle-id>', value: '' },
        { row: 'laptop/firewall', placeholder: '<team-id>', value: 'v' },
      ],
      [
        {
          row: '',
          service: '',
          authorization: '',
          identifier: '',
          identifierType: '',
          codeRequirement: '',
          ...noReceiver,
        },
        {
          row: 'laptop/privacy',
          service: 's',
          authorization: 'Allow',
          identifier: 'i',
          identifierType: 'bundleID',
          codeRequirement: 'r',
          ...noReceiver,
        },
      ],
    ),
    {
      values: [
        { row: 'laptop/firewall', placeholder: '<team-id>', value: 'v' },
      ],
      pppc: [
        {
          row: 'laptop/privacy',
          service: 's',
          authorization: 'Allow',
          identity: {
            identifier: 'i',
            identifierType: 'bundleID',
            codeRequirement: 'r',
          },
        },
      ],
    },
  )
  assert.deepEqual(page.bindingStateFor(null), { kind: 'not-set' })
  assert.equal(page.bindingStateFor(summary).kind, 'set')
})

test('the baseline page is reachable from capability-gated MDM navigation and masks every value input', async () => {
  const [manifest, router, source] = await Promise.all([
    readFile(new URL('../../app/route-manifest.ts', import.meta.url), 'utf8'),
    readFile(new URL('../../app/router.tsx', import.meta.url), 'utf8'),
    readFile(new URL('./MDMBaselinePage.tsx', import.meta.url), 'utf8'),
  ])
  assert.match(
    manifest,
    /id: 'mdm-baseline', path: '\/compliance\/macos-baseline', testPath: '\/compliance\/macos-baseline', label: 'macOS baseline', navigation: true, section: 'Compliance', rail: false, tab: 'mdm-baseline', capability: 'endpoint-secrets\.manage'/,
  )
  assert.match(router, /path: 'compliance\/macos-baseline'.*MDMBaselinePage/)
  const valueInput = source.match(
    /id=\{`binding-value-\$\{draft\.key\}`\}[\s\S]*?<\/Field>/,
  )
  assert.ok(valueInput, 'value field present')
  assert.match(valueInput[0], /type="password"/)
  assert.match(valueInput[0], /autoComplete="new-password"/)
  // No stored value is ever read into the form: there is no read API to call.
  assert.doesNotMatch(source, /defaultValue|loadBinding|readBinding/)
})

const digest = `sha256:${'a'.repeat(64)}`
const revisionsDocument = {
  format: 'brewmdm.macos-baseline.revisions.v1',
  revisions: [
    { revision: '2026.10.1', digest },
    { revision: '2026.11.1', digest },
  ],
}

test('the published revision list is parsed exactly and refuses extra fields', async () => {
  assert.deepEqual(
    api.parsePublishedRevisions(revisionsDocument),
    revisionsDocument.revisions,
  )
  assert.throws(() =>
    api.parsePublishedRevisions({ ...revisionsDocument, extra: true }),
  )
  assert.throws(() =>
    api.parsePublishedRevisions({
      ...revisionsDocument,
      revisions: [{ revision: '../x', digest }],
    }),
  )
  assert.throws(() =>
    api.parsePublishedRevisions({
      ...revisionsDocument,
      format: 'brewmdm.macos-baseline.bindings.v1',
    }),
  )
})

test('export and diff call the existing owner routes and keep the served bytes unchanged', async () => {
  const served = '{\n  "format": "x",\n  "rows": []\n}\n'
  await withFetch(
    async (path) =>
      new Response(served, {
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Disposition': path.includes('/diff/')
            ? 'attachment; filename="brewmdm-macos-baseline-diff-2026.10.1-to-2026.11.1.json"'
            : 'attachment; filename="brewmdm-macos-baseline-2026.11.1-server.json"',
        },
      }),
    async (calls) => {
      const exported = await api.exportBaseline('2026.11.1', 'server')
      assert.equal(
        calls[0].path,
        '/api/v1/mdm/baseline/revisions/2026.11.1/templates/server/export',
      )
      assert.equal(
        new Headers(calls[0].init.headers).get('X-CSRF-Token'),
        'synthetic-csrf',
      )
      assert.equal(calls[0].init.method, undefined)
      assert.equal(
        exported.filename,
        'brewmdm-macos-baseline-2026.11.1-server.json',
      )
      assert.equal(new TextDecoder().decode(exported.bytes), served)
      const diff = await api.diffBaseline('2026.10.1', '2026.11.1')
      assert.equal(
        calls[1].path,
        '/api/v1/mdm/baseline/revisions/2026.10.1/diff/2026.11.1',
      )
      assert.equal(api.diffText(diff), served)
    },
  )
  assert.throws(() => api.exportPath('2026.11.1/../x', 'laptop'))
  assert.throws(() => api.exportPath('2026.11.1', 'desktop'))
  assert.throws(() => api.diffPath('2026.10.1', 'latest'))
  assert.throws(() =>
    api.attachmentFilename('attachment; filename="../../etc/passwd"'),
  )
  assert.throws(() => api.attachmentFilename(null))
  assert.throws(() =>
    api.diffText({ filename: 'x', bytes: new Uint8Array([0xff, 0xfe]).buffer }),
  )
})

test('a refused export says the session lacks permission instead of reporting no revisions', async () => {
  await withFetch(
    async () => Response.json({ error: 'forbidden' }, { status: 403 }),
    async () => {
      const caught = await api.listPublishedRevisions().catch((error) => error)
      assert.equal(
        page.revisionsFailureMessage(caught, 'fallback'),
        page.revisionsForbiddenMessage,
      )
    },
  )
  await withFetch(
    async () => Response.json({ error: 'unavailable' }, { status: 503 }),
    async () => {
      const caught = await api.listPublishedRevisions().catch((error) => error)
      assert.notEqual(
        page.revisionsFailureMessage(caught, 'fallback'),
        page.revisionsForbiddenMessage,
      )
    },
  )
})

test('binding load and save failures state their cause, not a constant', async () => {
  await withFetch(
    async () => new Response('', { status: 403 }),
    async () => {
      const caught = await api
        .saveBinding({ values: [], pppc: [] })
        .catch((error) => error)
      assert.equal(
        page.errorMessage(caught, 'fallback'),
        'This session is not permitted to perform this action.',
      )
    },
  )
  await withFetch(
    async () => new Response('', { status: 503 }),
    async () => {
      const caught = await api.latestBindingRevision().catch((error) => error)
      assert.equal(
        page.errorMessage(caught, 'fallback'),
        'The server is temporarily unavailable.',
      )
    },
  )
  assert.equal(page.errorMessage(new Error('x'), 'fallback'), 'fallback')
})

test('an AppleEvents grant carries the entered receiver identity', () => {
  const grant = {
    row: 'laptop/privacy',
    service: 'AppleEvents',
    authorization: 'Allow',
    identifier: 'com.example.sender',
    identifierType: 'bundleID',
    codeRequirement: 'sender-requirement',
    receiverIdentifier: 'com.example.receiver',
    receiverIdentifierType: 'bundleID',
    receiverCodeRequirement: 'receiver-requirement',
  }
  assert.deepEqual(page.bindingInputFrom([], [grant]).pppc, [
    {
      row: 'laptop/privacy',
      service: 'AppleEvents',
      authorization: 'Allow',
      identity: {
        identifier: 'com.example.sender',
        identifierType: 'bundleID',
        codeRequirement: 'sender-requirement',
      },
      receiver: {
        identifier: 'com.example.receiver',
        identifierType: 'bundleID',
        codeRequirement: 'receiver-requirement',
      },
    },
  ])
  // Receiver keys match the route's exact identity schema.
  assert.deepEqual(
    Object.keys(page.bindingInputFrom([], [grant]).pppc[0].receiver).sort(),
    ['codeRequirement', 'identifier', 'identifierType'],
  )
})
