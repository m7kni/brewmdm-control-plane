import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import declarations from './server-response.fixture.json' with { type: 'json' }
import presetCapabilities from './read-roles.fixture.json' with { type: 'json' }

const descriptor = {
  family: 'declaration',
  schema: 'keyboard.settings',
  payloadType: 'com.apple.configuration.keyboard.settings',
  class: 'configuration',
  title: 'Keyboard settings',
  help: '',
  support: [{ OS: 'macOS', DeviceChannel: true }],
}
const storedDeclaration = {
  ...declarations.items[0],
  identifier: 'com.example.keyboard-fixture',
  class: descriptor.class,
  type: descriptor.payloadType,
}
const libraryEntry = {
  kind: 'declaration',
  id: storedDeclaration.id,
  identifier: storedDeclaration.identifier,
  name: 'Keyboard fixture',
  class: descriptor.class,
  type: descriptor.payloadType,
  payloadTypes: [],
  revisionId: storedDeclaration.revisionId,
  revisionCount: 1,
  updatedAt: declarations.readAt,
  targets: {
    total: 1,
    ok: 0,
    warn: 1,
    fail: 0,
    withdrawing: 0,
    unactivated: 0,
  },
  layerAssignments: null,
  worst: 'WARN',
}
const builder = {
  format: 'brewmdm.mdm-builder/v1',
  appleRevision: 'fixture',
}

test(
  'Declarations offers new authoring by capability while reopening requires Owner or Admin',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage({ serviceWorkers: 'block' })
      await page.addInitScript((fixtureOrigin) => {
        if (location.origin === fixtureOrigin)
          document.cookie =
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict'
      }, origin)
      let role = 'custom'
      let ownerAuthority = false
      const readGrants = ['fleet.read', 'operations.read']
      let capabilities = [...readGrants, 'operations.create']
      await page.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin || request.method() !== 'GET')
          return route.abort()
        switch (url.pathname) {
          case '/api/v1/session':
            // The serving OIDC projection omits both local credential fields.
            return route.fulfill({
              json: {
                authenticated: true,
                userId: '11111111-1111-4111-8111-111111111111',
                displayName: null,
                role,
                ownerAuthority,
                capabilities,
                scope: 'general',
                idleExpiresAt: new Date(Date.now() + 600_000).toISOString(),
                absoluteExpiresAt: new Date(Date.now() + 900_000).toISOString(),
              },
            })
          case '/api/v1/mdm/builder/library':
            return route.fulfill({
              json: {
                status: 'complete',
                readAt: declarations.readAt,
                items: [libraryEntry],
              },
            })
          case '/api/v1/mdm/declarations':
            return route.fulfill({
              json: { ...declarations, items: [storedDeclaration] },
            })
          case '/api/v1/mdm/builder/types':
            return route.fulfill({
              json: { ...builder, types: [{ ...descriptor, fieldCount: 0 }] },
            })
          case '/api/v1/mdm/builder/types/declaration/keyboard.settings':
            return route.fulfill({
              json: { ...builder, type: { ...descriptor, fields: [] } },
            })
          default:
            return url.pathname.startsWith('/api/')
              ? route.fulfill({ status: 404, json: {} })
              : route.continue()
        }
      })

      const openBuilder = async () => {
        await expect(
          page.getByRole('link', {
            name: `${capabilities.includes('operations.create') ? 'Edit' : 'View'} assignment for ${libraryEntry.name}`,
          }),
        ).toBeVisible()
        await page.getByRole('button', { name: 'New configuration' }).click()
        const drawer = page.getByRole('dialog', {
          name: 'Configuration builder',
        })
        await drawer.getByRole('button', { name: descriptor.schema }).click()
        await expect(
          drawer.getByRole('heading', { name: `${descriptor.schema} editor` }),
        ).toBeVisible()
        return drawer
      }
      await page.goto(origin)
      await page
        .getByRole('complementary')
        .getByRole('link', { name: 'Configuration', exact: true })
        .click()
      await expect(page).toHaveURL(/\/library$/u)
      await page
        .locator('#console-content')
        .getByRole('link', { name: 'Declaration diagnostics', exact: true })
        .click()
      await expect(page).toHaveURL(/\/library\/declarations$/u)
      const tabs = page.getByRole('navigation', {
        name: 'Configuration navigation',
      })
      await expect(
        tabs.getByRole('link', {
          name: 'Profiles and declarations',
          exact: true,
        }),
      ).toHaveAttribute('aria-current', 'page')
      await expect(
        tabs.getByRole('link', { name: 'Declarations', exact: true }),
      ).toHaveCount(0)
      const editor = await openBuilder()
      const identifier = editor.getByRole('textbox', {
        name: 'Declaration or profile identifier',
      })
      const reopen = editor.getByRole('button', {
        name: `Reopen ${storedDeclaration.identifier}`,
      })
      await expect(reopen).toHaveCount(0)
      // On the base, this same operations.create grant cannot enable the form.
      await expect(identifier).toBeEditable()
      await identifier.fill('com.example.new-keyboard-fixture')
      await editor
        .getByRole('textbox', { name: 'Target enrollment ID' })
        .fill(storedDeclaration.assignments[0].enrolmentId)
      const save = editor.getByRole('button', {
        name: 'Save and assign configuration',
      })
      await expect(save).toBeEnabled()

      capabilities = readGrants
      await page.reload()
      await openBuilder()
      await expect(identifier).toBeDisabled()
      await expect(save).toBeDisabled()
      await expect(reopen).toHaveCount(0)

      role = 'admin'
      capabilities = presetCapabilities.admin
      await page.reload()
      await openBuilder()
      await expect(reopen).toBeVisible()

      role = 'owner'
      ownerAuthority = true
      capabilities = presetCapabilities.owner
      await page.reload()
      await openBuilder()
      await expect(reopen).toBeVisible()
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)

test(
  'Declaration diagnostics routes only verified owners and preserves the filtered list',
  { timeout: 60000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    let browser
    try {
      await server.listen()
      const origin = server.resolvedUrls.local[0]
      const generated = {
        ...declarations.items[0],
        id: '11111111-1111-4111-8111-111111111112',
        identifier: 'com.example.keyboard.activation',
        origin: 'profile_route',
      }
      const missing = {
        ...storedDeclaration,
        id: '11111111-1111-4111-8111-111111111113',
        identifier: 'com.example.keyboard.missing',
      }
      const service = {
        ...storedDeclaration,
        id: '11111111-1111-4111-8111-111111111114',
        identifier: 'com.example.keyboard.service',
        origin: 'agent_package',
      }
      let capabilities = presetCapabilities.admin
      let restricted = false
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage({ serviceWorkers: 'block' })
      await page.addInitScript(() => {
        document.cookie =
          '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict'
      })
      await page.route('**/*', (route) => {
        const url = new URL(route.request().url())
        if (
          url.origin !== new URL(origin).origin ||
          route.request().method() !== 'GET'
        )
          return route.abort()
        if (url.pathname === '/api/v1/session')
          return route.fulfill({
            json: {
              authenticated: true,
              userId: '11111111-1111-4111-8111-111111111111',
              displayName: null,
              role: 'custom',
              ownerAuthority: false,
              capabilities,
              scope: 'general',
              idleExpiresAt: new Date(Date.now() + 600000).toISOString(),
              absoluteExpiresAt: new Date(Date.now() + 900000).toISOString(),
            },
          })
        if (url.pathname === '/api/v1/mdm/declarations')
          return route.fulfill({
            json: {
              ...declarations,
              items: [generated, service, missing, storedDeclaration],
            },
          })
        if (url.pathname === '/api/v1/mdm/builder/library')
          return restricted
            ? route.fulfill({ status: 403, json: {} })
            : route.fulfill({
                json: {
                  status: 'complete',
                  readAt: declarations.readAt,
                  items: [libraryEntry],
                },
              })
        return url.pathname.startsWith('/api/')
          ? route.fulfill({ status: 404, json: {} })
          : route.continue()
      })
      await page.goto(origin + 'library/declarations')
      const search = page.getByRole('searchbox', {
        name: 'Search declarations',
      })
      const row = (item) =>
        page.getByRole('row').filter({ hasText: item.identifier })
      await expect(row(generated)).toBeVisible()
      await expect(
        row(generated).getByRole('link', { name: /assignment/u }),
      ).toHaveCount(0)
      for (const item of [generated, service, missing]) {
        await expect(
          row(item).getByRole('link', { name: /assignment/u }),
        ).toHaveCount(0)
        await row(item)
          .getByRole('button', { name: /View details/u })
          .click()
        const details = page.getByRole('dialog')
        await expect(
          details.getByRole('link', { name: /assignment/u }),
        ).toHaveCount(0)
        await expect(details).toContainText(
          item === missing ? 'No matching library record' : 'Generated',
        )
        await page.keyboard.press('Escape')
        await expect(details).toHaveCount(0)
      }
      await search.fill('keyboard-fixture')
      await expect(row(generated)).toHaveCount(0)
      await row(storedDeclaration)
        .getByRole('link', { name: /Edit assignment/u })
        .click()
      await expect(page).toHaveURL(
        origin + 'library/configuration/declaration/' + storedDeclaration.id,
      )
      await page.getByRole('link', { name: /Declaration diagnostics/u }).click()
      await expect(search).toHaveValue('keyboard-fixture')
      await expect(row(generated)).toHaveCount(0)
      capabilities = presetCapabilities.auditor
      await page.reload()
      await expect(
        row(storedDeclaration).getByRole('link', { name: /View assignment/u }),
      ).toBeVisible()
      await expect(
        page.getByRole('link', { name: /Edit assignment/u }),
      ).toHaveCount(0)
      restricted = true
      await page.reload()
      await expect(row(storedDeclaration)).toContainText(
        'Library access unavailable',
      )
      await expect(
        row(storedDeclaration).getByRole('link', { name: /assignment/u }),
      ).toHaveCount(0)
      await expect(
        row(storedDeclaration).getByRole('button', { name: /View details/u }),
      ).toBeVisible()
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)
