import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { createPackageCatalogueAPI, parseRevision } = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/package-catalogue-api.ts',
)
const detail = JSON.parse(
  await readFile(
    new URL(
      '../../../../internal/httpapi/testdata/mdm-package-catalogue/item-detail.json',
      import.meta.url,
    ),
    'utf8',
  ),
)
const archiveSource = {
  downloadOrigin: 'https://downloads.example.test:443',
  requestedUrlSha256: 'a'.repeat(64),
  archiveSha256: 'b'.repeat(64),
}
const revision = { ...detail.revisions[0], sourceUrl: null, archiveSource }

test('ZIP import and item read preserve only the optional archive provenance', async () => {
  const item = detail.item.id
  const url = `/api/v1/mdm/package-catalogue/items/${item}`
  const zip = 'https://downloads.example.test/releases/example.zip'
  const wireDetail = {
    ...detail,
    revisions: [revision, ...detail.revisions.slice(1)],
  }
  const api = createPackageCatalogueAPI({
    submit: async (path, body, statuses) => {
      assert.equal(path, `${url}/revisions`)
      assert.deepEqual(body, { sourceUrl: zip })
      assert.deepEqual(statuses, [200, 201, 422])
      return revision
    },
    read: async (path) => {
      assert.equal(path, url)
      return wireDetail
    },
  })
  assert.deepEqual(await api.importFromURL(item, zip), {
    kind: 'admitted',
    revision,
  })
  assert.deepEqual(await api.readItem(item), wireDetail)
  assert.deepEqual(parseRevision(detail.revisions[0]), detail.revisions[0])
})

test('archive provenance refuses extra keys, URLs with other parts and invalid digests', () => {
  for (const extra of [
    null,
    { ...archiveSource, archiveSha256: 'b'.repeat(63) },
    { ...archiveSource, requestedUrlSha256: 'A'.repeat(64) },
    { ...archiveSource, archiveSha256: 1 },
    { ...archiveSource, path: '/releases/example.zip' },
    { downloadOrigin: archiveSource.downloadOrigin },
    ...[
      'http://downloads.example.test',
      'https://user@downloads.example.test',
      'https://downloads.example.test/',
      'https://downloads.example.test/a',
      'https://downloads.example.test?x=y',
      'https://downloads.example.test#x',
      'https://downloads.example.test:65536',
      'https://downloads.example.test\n',
    ].map((downloadOrigin) => ({ ...archiveSource, downloadOrigin })),
  ]) {
    assert.throws(() => parseRevision({ ...revision, archiveSource: extra }))
  }
  assert.throws(() => parseRevision({ ...revision, extra: true }))
  assert.throws(() =>
    parseRevision({
      ...revision,
      sourceUrl: 'https://downloads.example.test/example.pkg',
    }),
  )
})
