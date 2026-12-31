import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const base = '/api/v1/posture/benchmarks'
const digest = 'a'.repeat(64)
const olderDigest = 'b'.repeat(64)
const revision = `sha256:${digest}`
const olderRevision = `sha256:${olderDigest}`
const asOf = '2026-11-30T10:00:00Z'
const release = {
  title: 'Fixture benchmark',
  revision,
  release: 'fixture-release',
  baseline: { id: 'fixture', os: 'macOS', version: '27.0' },
  counts: { enforceable: 1, checkOnly: 0, unsupported: 1 },
}
const policyId = '11111111-1111-4111-8111-111111111111'
const record = {
  id: '22222222-2222-4222-8222-222222222222',
  baselineId: 'fixture',
  version: 2,
  revision,
  checkPolicyId: policyId,
  checkPolicyName: 'Fixture policy',
  checkPolicyRetired: true,
  checkPolicyRevision: 1,
  checkPolicyCurrentRevision: 3,
  importedBy: policyId,
  importedAt: asOf,
}
const file = { path: 'rules/firewall.yaml', blob: 'c'.repeat(40) }
const enforceable = {
  id: 'firewall_on',
  ...file,
  checkId: 'firewall_on',
  disposition: 'enforceable',
  reason: 'validated-setting-and-evidence',
  configuration: {
    family: 'profile',
    schema: 'com.apple.security.firewall',
    payloadType: 'com.apple.security.firewall',
    keys: [{ path: 'EnableFirewall', boolean: true }],
    target: {
      os: 'macOS',
      osVersion: '27.0',
      channel: 'device',
      enrollment: 'device',
      scope: 'system',
      supervised: false,
    },
  },
  posture: {
    policyId: 'macos',
    policyVersion: 1,
    ruleId: 'firewall',
    fact: 'firewall-enabled',
  },
  missing: null,
}
const unsupported = {
  id: 'audit_enabled',
  ...file,
  path: 'rules/audit.yaml',
  checkId: null,
  disposition: 'unsupported',
  reason: 'no-equivalent-evidence',
  configuration: null,
  posture: null,
  missing: 'audit-configuration',
}
const repository = 'https://example.invalid/fixture'
const commit = 'd'.repeat(40)
const detail = (selectedRevision) => ({
  schemaVersion: 1,
  benchmark: {
    ...release,
    revision: selectedRevision,
    shipped: selectedRevision === revision,
    source: {
      project: 'Fixture project',
      repository,
      release: 'fixture-release',
      commit,
      baseline: file,
      licence: { id: 'Fixture licence', url: repository, file },
      credits: file,
    },
    attribution: 'Fixture attribution',
    scope: { kind: 'fixture', name: 'Fixture scope' },
    rules: [enforceable, unsupported],
  },
})

const selector =
  'benchmark workbench keeps rules first and preserves list controls'

test(selector, { timeout: 60_000 }, async () => {
  const server = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  let browser
  const olderRead = Promise.withResolvers()
  let catalogueFails = false
  let largeCatalogue = false
  const extraRules = Array.from({ length: 30 }, (_, index) => ({
    ...unsupported,
    id: `fixture_check_${String(index + 1).padStart(2, '0')}`,
    path: `rules/fixture_check_${index + 1}.yaml`,
  }))
  try {
    await server.listen()
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
      timeout: 15_000,
    })
    const page = await browser.newPage({ serviceWorkers: 'block' })
    await page.addInitScript((fixtureOrigin) => {
      if (window.location.origin !== fixtureOrigin) return
      document.cookie =
        '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure; SameSite=Strict'
    }, origin)
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin || request.method() !== 'GET')
        return route.abort()
      if (url.pathname === base) {
        if (catalogueFails)
          return route.fulfill({ status: 503, json: { error: 'unavailable' } })
        const older = url.searchParams.get('cursor') === 'older-imports'
        return route.fulfill({
          json: {
            schemaVersion: 1,
            releases: [
              { ...release, latestImportVersion: 2, hasLiveImport: false },
            ],
            refusedReleases: [
              { name: 'Other fixture', code: 'consumer-drift' },
            ],
            imports: [
              older
                ? { ...record, version: 1, revision: olderRevision }
                : record,
            ],
            nextCursor: older ? null : 'older-imports',
          },
        })
      }
      if (url.pathname === `${base}/revisions/${digest}`) {
        const response = detail(revision)
        if (largeCatalogue) {
          response.benchmark.rules.push(...extraRules)
          response.benchmark.counts = { ...release.counts, unsupported: 31 }
        }
        return route.fulfill({ json: response })
      }
      if (url.pathname === `${base}/revisions/${olderDigest}`) {
        await olderRead.promise
        return route.fulfill({ json: detail(olderRevision) })
      }
      if (url.pathname === `${base}/revisions/${digest}/fleet`)
        return route.fulfill({
          json: {
            schemaVersion: 1,
            revision,
            asOf,
            macs: 3,
            rules: [
              {
                id: enforceable.id,
                states: { stale: 1 },
                unavailable: 1,
                notApplicable: 1,
              },
            ],
          },
        })
      if (
        !/^\/api(?:\/|$)/u.test(url.pathname) &&
        ['document', 'script', 'stylesheet'].includes(request.resourceType())
      )
        return route.continue()
      return route.abort()
    })
    const fixture = `${origin}/src/features/benchmarks/benchmark-workbench.fixture.html`
    await page.goto(fixture)
    const table = page.getByRole('table', { name: 'Benchmark rules' })
    const sortRule = table.getByRole('button', { name: 'Rule', exact: true })
    const firewall = table.getByRole('link', { name: enforceable.id })
    await expect(firewall).toBeVisible()
    await expect(sortRule).toBeVisible() // Red on the original fixed-order table.
    await expect(page.getByRole('table').first()).toHaveAccessibleName(
      'Benchmark rules',
    )
    await expect(firewall).toHaveAttribute(
      'href',
      `${repository}/blob/${commit}/${file.path}`,
    )
    await expect(
      table.getByRole('cell', {
        name: /1 Stale, 1 no evidence, 1 other macOS version/u,
      }),
    ).toBeVisible()

    const ids = table.getByRole('link')
    const sortCoverage = table.getByRole('button', {
      name: 'Coverage',
      exact: true,
    })
    await sortCoverage.click()
    await expect(ids).toHaveText([enforceable.id, unsupported.id])
    await sortCoverage.click()
    await expect(ids).toHaveText([unsupported.id, enforceable.id])
    await sortRule.click()
    await expect(ids).toHaveText([unsupported.id, enforceable.id])
    await sortRule.click()
    await expect(ids).toHaveText([enforceable.id, unsupported.id])
    const search = page.getByRole('searchbox', { name: 'Search rules' })
    const coverage = page.getByLabel('Coverage', { exact: true })
    await search.fill('  ENABLEFIREWALL  ')
    await expect(ids).toHaveText([enforceable.id])
    await coverage.selectOption('unsupported')
    await expect(
      page.getByText('No rules match your search and coverage.'),
    ).toBeVisible()
    await coverage.selectOption('enforceable')

    await page.getByRole('button', { name: 'Import benchmark' }).click()
    const dialog = page.getByRole('dialog', { name: 'Import benchmark' })
    await expect(dialog.getByLabel('Check policy name')).toHaveValue(
      'Fixture benchmark v3',
    )
    await page.keyboard.press('Escape')
    await expect(dialog).toBeHidden()
    await expect(search).toHaveValue('  ENABLEFIREWALL  ')

    await page.getByRole('link', { name: 'Import history' }).click()
    await expect(
      page.getByText(/Other fixture is not offered\./u),
    ).toBeVisible()
    const imports = page.getByRole('table', { name: 'Imports' })
    await expect(
      imports.getByRole('cell', {
        name: 'Fixture policy (retired), revision 3, imported as revision 1',
      }),
    ).toBeVisible()
    await page.getByRole('button', { name: 'Older imports' }).click()
    await expect(
      imports.getByRole('cell', { name: 'fixture v1' }),
    ).toBeVisible()
    await imports.getByRole('button', { name: 'Show rules' }).click()
    await expect(
      page.getByRole('region', { name: 'Benchmark rules list', exact: true }),
    ).toBeFocused()
    await expect(
      page.getByRole('status', { name: 'Loading benchmark rules' }),
    ).toHaveAttribute('aria-busy', 'true')
    await expect(table).toHaveCount(0)
    olderRead.resolve()
    await expect(ids).toHaveText([enforceable.id])
    await expect(search).toHaveValue('  ENABLEFIREWALL  ')
    await expect(coverage).toHaveValue('enforceable')
    await expect(
      table.getByRole('columnheader', { name: 'Rule' }),
    ).toHaveAttribute('aria-sort', 'descending')
    await expect(
      page.getByRole('button', { name: 'Import benchmark' }),
    ).toBeDisabled()
    await expect(
      page.getByRole('link', { name: 'Licence: Fixture licence' }),
    ).toBeVisible()

    catalogueFails = true
    await page.reload()
    await expect(page.getByText('Benchmarks could not be loaded')).toBeVisible()
    await expect(search).toBeEditable()
    catalogueFails = false
    await page.getByRole('button', { name: 'Retry' }).click()
    await expect(firewall).toBeVisible()

    largeCatalogue = true
    await page.reload()
    const pages = page.getByRole('group', { name: 'Benchmark rule pages' })
    await expect(pages).toContainText('Rules 1 to 25 of 32 matching')
    await expect(
      table.getByRole('link', { name: extraRules.at(-1).id }),
    ).toHaveCount(0)
    await pages.getByRole('button', { name: 'Next page' }).click()
    await expect(pages).toContainText('Rules 26 to 32 of 32 matching')
    await expect(
      table.getByRole('link', { name: extraRules.at(-1).id }),
    ).toBeVisible()
    await search.fill('EnableFirewall')
    await expect(firewall).toBeVisible()
    await expect(pages).toHaveCount(0)
    await expect(
      table.getByRole('cell', { name: /1 Stale, 1 no evidence/u }),
    ).toBeVisible()
    await page.getByRole('link', { name: 'Import history' }).click()
    await expect(imports).toBeVisible()
    await expect(table).toHaveCount(0)
    await page.getByRole('link', { name: 'Rule catalogue' }).click()
    await expect(search).toHaveValue('EnableFirewall')
    await expect(firewall).toBeVisible()
  } finally {
    olderRead.resolve()
    try {
      await browser?.close()
    } finally {
      await server.close()
    }
  }
})
