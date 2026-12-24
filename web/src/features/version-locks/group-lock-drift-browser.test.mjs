import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const api = '/api/v1/version-locks'
const collectedAt = '2026-12-12T10:00:00Z'
const appliedReceiptAt = '2026-12-11T10:00:00Z'
const groupId = '11111111-1111-4111-8111-111111111111'
const observed = '22222222-2222-4222-8222-222222222222'
const headless = '33333333-3333-4333-8333-333333333333'
const signed = '44444444-4444-4444-8444-444444444444'
const observationId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const formula = 'homebrew/core/tree'
const group = {
  id: groupId,
  name: 'Design laptops',
  kind: 'static',
  description: null,
  currentRevision: 5,
  memberCount: 2,
  endpointCount: 2,
  createdAt: collectedAt,
  updatedAt: collectedAt,
  ownership: null,
}
const original = {
  manifestId: '55555555-5555-4555-8555-555555555555',
  manifestDigest: 'a'.repeat(64),
  snapshotId: 'fixture-original',
  createdAt: '2026-12-10T10:00:00Z',
}
const replacement = {
  manifestId: '66666666-6666-4666-8666-666666666666',
  manifestDigest: 'b'.repeat(64),
  snapshotId: 'fixture-replacement',
  createdAt: '2026-12-13T10:00:00Z',
}
const assignment = {
  endpointId: signed,
  effectiveRevision: 7,
  manifestDigest: original.manifestDigest,
  snapshotId: original.snapshotId,
  appliedReceiptAt,
}

const items = (rows) => ({ json: { items: rows } })

// The browser gets the existing owner API shapes. The signed endpoint's
// assignment is independent of the two members' advisory group comparison.
function lockFixture() {
  const writes = []
  let manifest = null
  let revision = 0
  return {
    writes,
    sourceEdited: false,
    driftUnavailable: false,
    respond(path, request) {
      if (
        path === `${api}/group-locks/${groupId}` &&
        request.method() === 'PUT'
      ) {
        const write = request.postDataJSON()
        writes.push(write)
        if (write.expectedRevision !== revision)
          return { status: 409, json: { error: 'group-lock-changed' } }
        const next = [original, replacement].find(
          (candidate) => candidate.manifestDigest === write.manifestDigest,
        )
        if (!next) return { status: 404 }
        manifest = next
        revision += 1
        return {
          json: {
            groupId,
            revision,
            manifestDigest: manifest.manifestDigest,
            changed: true,
          },
        }
      }
      if (request.method() !== 'GET') return { status: 405 }
      switch (path) {
        case '/api/v1/device-groups':
          return { json: { items: [group], nextCursor: null } }
        case api:
          return items(this.sourceEdited ? [replacement, original] : [original])
        case `${api}/group-locks`:
          return items(
            manifest
              ? [
                  {
                    groupId,
                    groupName: group.name,
                    revision,
                    manifestDigest: manifest.manifestDigest,
                    snapshotId: manifest.snapshotId,
                    sourceStale: this.sourceEdited && manifest === original,
                    changedAt:
                      manifest === original
                        ? collectedAt
                        : replacement.createdAt,
                    memberCount: group.endpointCount,
                    conflictCount: 0,
                  },
                ]
              : [],
          )
        case `${api}/assignments`:
          return items([assignment])
        case `${api}/drift`: {
          if (this.driftUnavailable) return { status: 503, json: {} }
          const rows = [
            {
              endpointId: signed,
              manifestDigest: assignment.manifestDigest,
              effectiveRevision: assignment.effectiveRevision,
              groupId: null,
              identity: formula,
              status: 'different',
              observationId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
              collectedAt,
              observedAt: collectedAt,
            },
          ]
          if (manifest) {
            const comparison = {
              manifestDigest: manifest.manifestDigest,
              effectiveRevision: null,
              groupId,
              identity: formula,
            }
            rows.push(
              {
                ...comparison,
                endpointId: observed,
                status: manifest === original ? 'exact' : 'different',
                observationId,
                collectedAt,
                observedAt: collectedAt,
              },
              {
                ...comparison,
                endpointId: headless,
                status: 'unproven',
                observationId: null,
                collectedAt: null,
                observedAt: null,
              },
            )
          }
          return items(rows)
        }
        default:
          return { status: 404 }
      }
    },
  }
}

test(
  'an Owner can set and replace a group lock without mixing assignment, receipt and inventory',
  { timeout: 60_000 },
  async (t) => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    t.after(() => server.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    const page = await browser.newPage({
      serviceWorkers: 'block',
      viewport: { width: 1440, height: 1000 },
      reducedMotion: 'reduce',
    })
    const fixture = lockFixture()
    await page.route('**/*', async (route) => {
      const request = route.request()
      const { origin: requestOrigin, pathname } = new URL(request.url())
      if (requestOrigin !== origin) return route.abort()
      if (!pathname.startsWith('/api/')) return route.continue()
      if (pathname === '/api/v1/session') {
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '77777777-7777-4777-8777-777777777777',
            displayName: 'Fixture Owner',
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities: [
              'fleet.read',
              'device-groups.read',
              'policy.activate',
            ],
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
          },
        })
      }
      return route.fulfill(fixture.respond(pathname, request))
    })

    await page.goto(origin)
    await page
      .getByRole('complementary')
      .getByRole('link', { name: 'Software', exact: true })
      .click()
    await page
      .getByRole('navigation', { name: 'Software navigation' })
      .getByRole('link', { name: 'Version locks', exact: true })
      .click()
    await expect(page).toHaveURL(`${origin}/software/version-locks`)
    await expect(
      page.getByText('No group locks', { exact: true }),
    ).toBeVisible()

    const dialog = page.getByRole('dialog', {
      name: 'Lock a group to a manifest',
    })
    const selectManifest = dialog.getByRole('combobox', {
      name: 'Manifest',
      exact: true,
    })
    const save = dialog.getByRole('button', {
      name: 'Save group lock',
      exact: true,
    })
    await page
      .getByRole('button', { name: 'Lock a group', exact: true })
      .click()
    await dialog
      .getByRole('checkbox', { name: `Select ${group.name}`, exact: true })
      .check()
    await selectManifest.selectOption(original.manifestDigest)
    await save.click()
    await expect(dialog).toHaveCount(0)

    const lock = page
      .getByRole('table', { name: 'Device group version locks' })
      .getByRole('row')
      .filter({ hasText: group.name })
    const stale = lock.getByText(/Brewfile has changed since it was generated/u)
    await expect(lock).toContainText(original.snapshotId)
    await expect(lock).toContainText(original.manifestDigest)
    await expect(stale).toHaveCount(0)
    await expect(lock.getByRole('link', { name: group.name })).toHaveAttribute(
      'href',
      `/devices/groups/${groupId}`,
    )

    const byEndpoint = (table, endpoint) =>
      table.getByRole('row').filter({ hasText: endpoint })
    const assignments = page.getByRole('table', {
      name: 'Current advisory version-lock assignments',
    })
    const receipt = byEndpoint(assignments, signed).locator('time')
    await expect(receipt).toHaveAttribute(
      'datetime',
      new Date(appliedReceiptAt).toISOString(),
    )
    await expect(byEndpoint(assignments, observed)).toHaveCount(0)
    const drift = page.getByRole('table', {
      name: 'Observed version-lock drift',
    })
    const groupDrift = byEndpoint(drift, observed)
    const withoutObservation = byEndpoint(drift, headless)
    const signedDrift = byEndpoint(drift, signed)
    await expect(groupDrift).toContainText(
      `Group lock: ${group.name} (not yet delivered)`,
    )
    await expect(groupDrift).toContainText(formula)
    await expect(groupDrift).toContainText(original.manifestDigest)
    await expect(groupDrift).toContainText('Drift: exact')
    await expect(groupDrift).toContainText(observationId)
    await expect(groupDrift.locator('time')).toHaveAttribute(
      'datetime',
      new Date(collectedAt).toISOString(),
    )
    await expect(
      groupDrift.getByRole('link', { name: /view inventory/i }),
    ).toHaveAttribute('href', `/devices/${observed}?tab=software`)
    await expect(withoutObservation).toContainText('Drift: unproven')
    await expect(withoutObservation).toContainText('No observation')
    await expect(withoutObservation.locator('time')).toHaveCount(0)
    await expect(signedDrift).toContainText(
      `Signed revision ${assignment.effectiveRevision}`,
    )
    await expect(signedDrift).toContainText('Drift: different')

    // A failed read must not pass off the old comparison as a fresh result
    // or replace the displayed assignment and inventory with an empty page.
    fixture.sourceEdited = true
    fixture.driftUnavailable = true
    await page.getByRole('button', { name: 'Refresh', exact: true }).click()
    const partial = page.getByRole('heading', { name: 'Refresh is partial' })
    await expect(partial).toBeVisible()
    await expect(stale).toHaveCount(0)
    await expect(groupDrift).toContainText(observationId)
    fixture.driftUnavailable = false
    await page.getByRole('button', { name: 'Try again', exact: true }).click()
    await expect(partial).toHaveCount(0)
    await expect(stale).toBeVisible()
    await expect(lock).toContainText(original.manifestDigest)
    await expect(groupDrift).toContainText('Drift: exact')

    await lock.getByRole('button', { name: 'Change lock', exact: true }).click()
    await expect(selectManifest).toHaveValue(original.manifestDigest)
    await selectManifest.selectOption(replacement.manifestDigest)
    await save.click()
    await expect(dialog).toHaveCount(0)
    await expect(lock).toContainText(replacement.manifestDigest)
    await expect(lock).not.toContainText(original.manifestDigest)
    await expect(stale).toHaveCount(0)
    await expect(groupDrift).toContainText(replacement.manifestDigest)
    await expect(groupDrift).toContainText('Drift: different')
    await expect(groupDrift).toContainText(observationId)
    await expect(withoutObservation).toContainText('Drift: unproven')
    await expect(signedDrift).toContainText(original.manifestDigest)
    await expect(receipt).toHaveAttribute(
      'datetime',
      new Date(appliedReceiptAt).toISOString(),
    )
    assert.deepEqual(fixture.writes, [
      { manifestDigest: original.manifestDigest, expectedRevision: 0 },
      { manifestDigest: replacement.manifestDigest, expectedRevision: 1 },
    ])
  },
)
