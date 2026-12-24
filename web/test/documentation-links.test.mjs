import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'

test('one Vite build input relocates Help, connector guides and runbooks', async (t) => {
  const envDir = await mkdtemp(join(tmpdir(), 'console-docs-'))
  t.after(() => rm(envDir, { recursive: true, force: true }))
  await writeFile(
    join(envDir, '.env'),
    'VITE_BREWMDM_DOCS_BASE_URL=https://docs.example.test/manuals\n',
  )
  const server = await createServer({
    appType: 'custom',
    envDir,
    server: { hmr: false, middlewareMode: true },
  })
  try {
    const links = await server.ssrLoadModule('/src/lib/runbook-links.ts')
    const home = 'https://docs.example.test/manuals/'
    const controlPlane = `${home}brewmdm-control-plane/`
    assert.equal(links.documentationHomeHref, home)
    assert.equal(
      links.connectorGuideHrefs.identityProvider,
      `${controlPlane}guide/self-hosting/identity-provider/`,
    )
    assert.equal(
      links.adeTokenRenewalRunbookHref,
      `${controlPlane}runbooks/ade-token-renewal/`,
    )
    assert.equal(links.isRunbookHref(links.adeTokenRenewalRunbookHref), true)
  } finally {
    await server.close()
  }
})
