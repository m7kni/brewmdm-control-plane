import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const save = await server.ssrLoadModule(
  '/src/features/mdm-configuration/builder-save.ts',
)
const replace = await server.ssrLoadModule(
  '/src/features/mdm-configuration/ReplaceAssetFile.tsx',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

const limits = JSON.parse(
  await readFile(
    new URL('../../../../api/admin-api-limits.v1.json', import.meta.url),
    'utf8',
  ),
)
const bounded = limits.declarationAssetBytes
const archive = limits.declarationArchiveAssetBytes

const declarationId = '11111111-1111-4111-8111-111111111111'
const data = 'com.apple.asset.data'

test('asset upload limits follow the content, as the server does', () => {
  assert.equal(save.maximumUploadBytes(data, 'application/zip'), archive)
  assert.equal(
    save.maximumUploadBytes(data, 'application/octet-stream'),
    archive,
  )
  for (const media of [
    'application/json',
    'application/x-plist',
    'Application/Plist',
    'application/xml',
    'text/plain; charset=utf-8',
    'application/vnd.example+json',
    '',
  ])
    assert.equal(save.maximumUploadBytes(data, media), bounded, media)
  assert.equal(
    save.maximumUploadBytes(
      'com.apple.asset.credential.userpassword',
      'application/zip',
    ),
    bounded,
  )
})

// The bounds are api/admin-api-limits.v1.json's, which the server reads too;
// none of the console files that enforce or describe them writes one itself:
// not as a byte count, a mebibyte shift or a mebibyte figure in prose.
function boundLiterals(bound) {
  const mebibyte = 1024 * 1024
  const literals = [new RegExp(`\\b${bound}\\b`)]
  if (bound % mebibyte === 0) {
    const figure = bound / mebibyte
    literals.push(
      new RegExp(`\\b${figure}\\s*<<\\s*20\\b`),
      new RegExp(`\\b${figure}\\s*MiB\\b`),
    )
  }
  return literals
}

test('the asset file bounds come only from the limits file', async () => {
  assert.equal(save.maximumAssetBytes, bounded)
  assert.equal(save.maximumArchiveAssetBytes, archive)
  const literals = [...boundLiterals(bounded), ...boundLiterals(archive)]
  for (const sample of ['1 << 20', '64<<20', 'up to 64 MiB', '1 MiB for JSON'])
    assert.ok(
      literals.some((literal) => literal.test(sample)),
      `guard missed ${sample}`,
    )
  for (const name of [
    'builder-save.ts',
    'builder-errors.ts',
    'ReplaceAssetFile.tsx',
    'ConfigurationBuilderPage.tsx',
  ]) {
    const source = await readFile(new URL(name, import.meta.url), 'utf8')
    for (const literal of literals)
      assert.doesNotMatch(source, literal, `${name} writes an asset bound`)
  }
})

test('a replacement keeps its key for a retry and takes a new one for a new file or content type', () => {
  let minted = 0
  const mint = () => `asset-replace-key-${++minted}`
  const file = { name: 'service.zip', bytes: new Uint8Array(1) }
  const first = replace.replacementRequest(null, file, 'application/zip', mint)
  assert.equal(first.key, 'asset-replace-key-1')
  assert.equal(
    replace.replacementRequest(first, file, 'application/zip', mint),
    first,
  )
  const retyped = replace.replacementRequest(
    first,
    file,
    'application/octet-stream',
    mint,
  )
  assert.equal(retyped.key, 'asset-replace-key-2')
  const repicked = replace.replacementRequest(
    retyped,
    { ...file },
    'application/octet-stream',
    mint,
  )
  assert.equal(repicked.key, 'asset-replace-key-3')
})

test('a replacement drops the server-derived Reference and Authentication', () => {
  const payload = {
    Reference: {
      DataURL: 'https://assets.example.test/x',
      ContentType: 'application/zip',
    },
    Authentication: { Type: 'MDM' },
    Other: 1,
  }
  assert.deepEqual(replace.replacementPayload(payload), { Other: 1 })
  assert.equal(replace.currentAssetContentType(payload), 'application/zip')
  assert.equal(replace.currentAssetContentType({}), '')
})

test('a hosted credential opens an empty typed replacement, not an ordinary file upload', () => {
  const html = renderToStaticMarkup(
    createElement(replace.ReplaceAssetFile, {
      declarationId,
      type: 'com.apple.asset.credential.userpassword',
      identifier: 'com.example.credential-asset',
      payload: {
        Reference: { ContentType: 'application/json' },
        Authentication: { Type: 'MDM' },
      },
    }),
  )
  assert.match(html, /type="password"[^>]*value=""/u)
  assert.doesNotMatch(html, /type="file"/u)
  assert.match(
    html,
    /<button[^>]*disabled=""[^>]*>Replace credential<\/button>/u,
  )
})

test('the binary upload sends the declaration and then the raw file', async (t) => {
  const calls = []
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture-csrf' }
  t.after(() => {
    delete globalThis.document
  })
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    calls.push({ url, init })
    return new Response(JSON.stringify({ declarationId, state: 'saved' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  })
  const bytes = new Uint8Array(bounded + 7).fill(7)
  const id = await save.uploadDeclarationFile(
    {
      declarationId,
      type: data,
      identifier: 'com.example.archive',
      payload: { Other: true },
      enrolmentIds: [],
      file: { name: 'service.zip', contentType: 'application/zip', bytes },
    },
    'fixture-upload-key-0001',
  )
  assert.equal(id, declarationId)
  assert.equal(calls.length, 1)
  const { url, init } = calls[0]
  assert.equal(url, '/api/v1/mdm/declarations/upload')
  assert.equal(init.method, 'POST')
  assert.equal(init.headers['X-CSRF-Token'], 'fixture-csrf')
  assert.equal(init.headers['Idempotency-Key'], 'fixture-upload-key-0001')
  assert.equal('Content-Type' in init.headers, false)
  const entries = [...init.body.entries()]
  assert.deepEqual(
    entries.map(([name]) => name),
    ['declaration', 'file'],
  )
  const declaration = JSON.parse(entries[0][1])
  assert.deepEqual(declaration, {
    declarationId,
    class: 'asset',
    type: data,
    identifier: 'com.example.archive',
    payload: btoa(JSON.stringify({ Other: true })),
    enrolmentIds: [],
  })
  const file = entries[1][1]
  assert.equal(file.name, 'service.zip')
  assert.equal(file.type, 'application/zip')
  assert.deepEqual(new Uint8Array(await file.arrayBuffer()), bytes)
})

test('the binary upload refuses files over their content limit before sending', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('must not send')
  })
  await assert.rejects(
    save.uploadDeclarationFile(
      {
        declarationId,
        type: data,
        identifier: 'com.example.settings',
        payload: {},
        enrolmentIds: [],
        file: {
          name: 'settings.plist',
          contentType: 'application/x-plist',
          bytes: new Uint8Array(bounded + 1),
        },
      },
      'fixture-upload-key-0002',
    ),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 413,
  )
  assert.equal(fetch.mock.callCount(), 0)
})
