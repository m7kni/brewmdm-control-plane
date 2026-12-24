import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const bound = await server.ssrLoadModule(
  '/src/features/mdm-profiles/profile-upload-limit.ts',
)
const limits = JSON.parse(
  await readFile(
    new URL('../../../../api/mdm-settings-limits.v1.json', import.meta.url),
    'utf8',
  ),
)

test('the console profile upload bound is the limits file value', async () => {
  assert.equal(bound.profileUploadBytes, limits.profileUploadBytes)
  assert.equal(bound.profileTooLarge(limits.profileUploadBytes), false)
  assert.equal(bound.profileTooLarge(limits.profileUploadBytes + 1), true)
  assert.match(bound.profileTooLargeMessage(), /1 MiB/u)
})

test('the profile page checks the bound before reading the file', async () => {
  const page = await readFile(
    new URL('./MDMProfilesPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(page, /profileTooLarge\(file\.size\)/u)
  assert.ok(
    page.indexOf('profileTooLarge(file.size)') <
      page.indexOf('await file.arrayBuffer()'),
  )
})

test.after(async () => {
  await server.close()
})
