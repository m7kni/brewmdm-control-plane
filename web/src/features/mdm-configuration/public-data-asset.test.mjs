import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { isPublicDataAsset, publicDataAssetDraft, publicDataAssetReady } =
  await server.ssrLoadModule(
    '/src/features/mdm-configuration/PublicDataAssetFields.tsx',
  )

test('the public asset draft requires metadata for a direct download', () => {
  assert.equal(isPublicDataAsset({}), false)
  assert.equal(publicDataAssetReady(publicDataAssetDraft()), false)
  const reference = {
    DataURL: 'https://static.example.test/data-v1.txt',
    ContentType: 'text/plain',
    Size: 5,
    'Hash-SHA-256':
      '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
  }
  const payload = publicDataAssetDraft(reference)
  assert.equal(isPublicDataAsset(payload), true)
  assert.equal(publicDataAssetReady(payload), true)
  assert.deepEqual(payload, {
    Authentication: { Type: 'None' },
    Reference: reference,
  })
  for (const invalid of [
    { DataURL: `${reference.DataURL}?proof=fixture` },
    { Size: 0 },
    { 'Hash-SHA-256': 'not-a-hash' },
  ])
    assert.equal(
      publicDataAssetReady(publicDataAssetDraft({ ...reference, ...invalid })),
      false,
    )
})
