import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../test/fixtures/console-walk-api.mjs'

const repoRoot = fileURLToPath(new URL('../../../', import.meta.url))
const docsDir = join(repoRoot, 'docs')
const docsManifestPath = join(repoRoot, 'docs.toml')

function parseTomlArrayEntries(manifest, key) {
  const startMatch = new RegExp(`^${key}\\s*=\\s*\\[`, 'mu').exec(manifest)
  assert.ok(startMatch, `docs.toml has no ${key} = [ array`)
  const after = manifest.slice(startMatch.index + startMatch[0].length)
  const endIndex = after.indexOf('\n]')
  assert.notEqual(endIndex, -1, `docs.toml ${key} array is unterminated`)
  const block = after.slice(0, endIndex)
  return [...block.matchAll(/"([^"]+)"/gu)].map((match) => match[1])
}

function parseNavMarkdownFiles(manifest) {
  const navStart = manifest.indexOf('[[site.nav]]')
  assert.notEqual(navStart, -1, 'docs.toml has no [[site.nav]] section')
  const navBlock = manifest.slice(navStart)
  return [...navBlock.matchAll(/"([^"]+\.md)"/gu)].map((match) => match[1])
}

function globToRegExp(pattern) {
  if (pattern.endsWith('/**')) {
    const prefix = pattern.slice(0, -3).replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')
    return new RegExp(`^${prefix}(?:/.*)?$`, 'u')
  }
  const escaped = pattern
    .replace(/[.+?^${}()|[\]\\]/gu, '\\$&')
    .replace(/\*/gu, '[^/]*')
  return new RegExp(`^${escaped}$`, 'u')
}

function resolveDocMarkdown(docPath) {
  const trimmed = docPath.replace(/^\/+|\/+$/gu, '')
  if (trimmed === '') {
    return existsSync(join(docsDir, 'index.md')) ? 'index.md' : undefined
  }
  if (trimmed.endsWith('.md')) {
    return existsSync(join(docsDir, trimmed)) ? trimmed : undefined
  }
  const indexCandidate = `${trimmed}/index.md`
  if (existsSync(join(docsDir, indexCandidate))) return indexCandidate
  const fileCandidate = `${trimmed}.md`
  if (existsSync(join(docsDir, fileCandidate))) return fileCandidate
  return undefined
}

function markdownHeadingSlugs(markdown) {
  const slugs = new Set()
  let inFence = false
  for (const line of markdown.split(/\r?\n/u)) {
    const trimmed = line.trim()
    if (trimmed.startsWith('```') || trimmed.startsWith('~~~')) {
      inFence = !inFence
      continue
    }
    if (inFence) continue
    const match = /^#{1,6}\s+(.+?)\s*$/u.exec(trimmed)
    if (match === null) continue
    const slug = match[1]
      .replace(/`/gu, '')
      .toLowerCase()
      .replace(/[^\w\s-]/gu, '')
      .trim()
      .replace(/\s+/gu, '-')
    if (slug !== '') slugs.add(slug)
  }
  return slugs
}

test('contextual Help mapping targets existing published docs, honours the configured base, and updates the Help dialog per route', async (t) => {
  const envDir = await mkdtemp(join(tmpdir(), 'console-shell-help-'))
  t.after(() => rm(envDir, { recursive: true, force: true }))
  const customBase = 'https://docs.example.test/manuals'
  await writeFile(
    join(envDir, '.env'),
    `VITE_BREWMDM_DOCS_BASE_URL=${customBase}\n`,
  )

  const server = await createServer({
    envDir,
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  t.after(() => server.close())
  await server.listen()

  const { consoleRoutes } = await server.ssrLoadModule(
    '/src/app/route-manifest.ts',
  )
  const { documentationHomeHref } = await server.ssrLoadModule(
    '/src/lib/runbook-links.ts',
  )
  const { contextualHelpByRouteId, contextualHelpForPath } =
    await server.ssrLoadModule('/src/app/ShellHelp.tsx')

  const expectedHome = `${customBase}/`
  const expectedControlPlaneDocs = `${expectedHome}brewmdm-control-plane/`
  assert.equal(documentationHomeHref, expectedHome)

  const routeIds = new Set(consoleRoutes.map((route) => route.id))
  const mappedEntries = Object.entries(contextualHelpByRouteId)
  assert.ok(mappedEntries.length > 0)

  const manifest = readFileSync(docsManifestPath, 'utf8')
  const publishMatchers = [
    ...parseTomlArrayEntries(manifest, 'publish'),
    ...parseNavMarkdownFiles(manifest),
  ].map(globToRegExp)
  const excludeMatchers = [
    ...parseTomlArrayEntries(manifest, 'exclude'),
    'history/**',
    'superpowers/**',
  ].map(globToRegExp)

  for (const [routeId, link] of mappedEntries) {
    assert.ok(routeIds.has(routeId), `unknown route id: ${routeId}`)
    assert.ok(link.label.length > 0, `${routeId} must have a link label`)
    assert.doesNotMatch(
      link.label,
      /Documentation|API reference/iu,
      `${routeId} label must stay distinct from general Help links`,
    )
    assert.ok(
      link.href.startsWith(expectedControlPlaneDocs),
      `${routeId} href ${link.href} must use ${expectedControlPlaneDocs}`,
    )
    const relativeTarget = link.href.slice(expectedControlPlaneDocs.length)
    const [docPath, fragment] = relativeTarget.split('#')
    const docRel = resolveDocMarkdown(docPath)
    assert.ok(
      docRel !== undefined,
      `${routeId} target ${docPath} does not exist under docs/`,
    )
    assert.equal(
      excludeMatchers.some((matcher) => matcher.test(docRel)),
      false,
      `${routeId} target ${docRel} is excluded in docs.toml`,
    )
    assert.equal(
      publishMatchers.some((matcher) => matcher.test(docRel)),
      true,
      `${routeId} target ${docRel} is not published in docs.toml`,
    )
    if (fragment !== undefined && fragment !== '') {
      const slugs = markdownHeadingSlugs(
        readFileSync(join(docsDir, docRel), 'utf8'),
      )
      assert.ok(
        slugs.has(decodeURIComponent(fragment)),
        `${routeId} anchor #${fragment} not found in ${docRel}`,
      )
    }
  }

  assert.equal(contextualHelpForPath('/'), undefined)
  assert.equal(contextualHelpForPath('/settings/organisation'), undefined)
  assert.equal(contextualHelpForPath('/does-not-exist'), undefined)

  const browser = await chromium.launch(browserLaunchOptions())
  t.after(() => browser.close())
  const page = await browser.newPage({
    serviceWorkers: 'block',
    viewport: { width: 1280, height: 900 },
    reducedMotion: 'reduce',
  })
  const origin = `http://127.0.0.1:${server.httpServer.address().port}`
  const session = {
    authenticated: true,
    userId: '33333333-3333-4333-8333-333333333333',
    displayName: 'Fixture operator',
    role: 'owner',
    ownerAuthority: true,
    scope: 'general',
    capabilities: [
      ...new Set(consoleRoutes.flatMap((route) => route.capability ?? [])),
    ],
    idleExpiresAt: '2099-12-10T12:00:00Z',
    absoluteExpiresAt: '2099-12-10T12:00:00Z',
  }

  await page.route('**/*', (route) => {
    const url = new URL(route.request().url())
    if (url.origin !== origin) return route.abort()
    if (url.pathname === '/healthz')
      return route.fulfill({ json: { status: 'ok' } })
    if (url.pathname === '/readyz')
      return route.fulfill({ json: { status: 'ready' } })
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (url.pathname === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
        },
        json: session,
      })
    const answer = consoleAnswer(url.pathname, url)
    return answer === undefined
      ? route.fulfill({ status: 503, json: {} })
      : route.fulfill({ json: answer })
  })

  await t.test(
    'mapped screen shows its contextual link and general links',
    async () => {
      await page.goto(`${origin}/devices`)
      await page.getByRole('button', { name: 'Help', exact: true }).click()
      const help = page.getByRole('dialog', { name: 'Help', exact: true })
      await expect(help.getByRole('link')).toHaveCount(3)
      const contextual = help.getByRole('link', {
        name: 'Device administration guide',
        exact: true,
      })
      await expect(contextual).toHaveAttribute(
        'href',
        `${expectedControlPlaneDocs}device-administration/`,
      )
      await expect(contextual).toHaveAttribute('target', '_blank')
      await expect(
        help.getByRole('link', { name: 'Documentation', exact: true }),
      ).toHaveAttribute('href', expectedHome)
      await expect(
        help.getByRole('link', { name: 'API reference', exact: true }),
      ).toHaveAttribute('href', '/api/v1/openapi.json')
      await page.keyboard.press('Escape')
      await expect(help).not.toBeVisible()
    },
  )

  await t.test(
    'parameterised mapped screen resolves its contextual link',
    async () => {
      await page.goto(
        `${origin}/library/scripts/11111111-1111-4111-8111-111111111111`,
      )
      await page.getByRole('button', { name: 'Help', exact: true }).click()
      const help = page.getByRole('dialog', { name: 'Help', exact: true })
      await expect(help.getByRole('link')).toHaveCount(3)
      await expect(
        help.getByRole('link', {
          name: 'Managed scripts guide',
          exact: true,
        }),
      ).toHaveAttribute(
        'href',
        `${expectedControlPlaneDocs}device-administration/#managed-scripts`,
      )
      await page.keyboard.press('Escape')
      await expect(help).not.toBeVisible()
    },
  )

  await t.test('unmapped screens show the general links only', async () => {
    for (const path of ['/', '/settings/organisation']) {
      await page.goto(`${origin}${path}`)
      await page.getByRole('button', { name: 'Help', exact: true }).click()
      const help = page.getByRole('dialog', { name: 'Help', exact: true })
      await expect(help.getByRole('link')).toHaveCount(2)
      await expect(
        help.getByRole('link', { name: 'Documentation', exact: true }),
      ).toHaveAttribute('href', expectedHome)
      await expect(
        help.getByRole('link', { name: 'API reference', exact: true }),
      ).toHaveAttribute('href', '/api/v1/openapi.json')
      await page.keyboard.press('Escape')
      await expect(help).not.toBeVisible()
    }
  })
})
