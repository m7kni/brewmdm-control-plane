import grants from '../../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

test(
  'fleet readers can open self-service requests without a catalogue read',
  { timeout: 60000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({ serviceWorkers: 'block' })

    const requests = '/api/v1/mdm/self-service/requests'
    const unexpected = []
    let canDecide = true
    let scoped = false
    const decisions = []
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '11111111-1111-4111-8111-111111111111',
            displayName: 'Fixture operator',
            role: canDecide ? 'operator' : 'custom',
            ownerAuthority: false,
            ...(scoped ? { deviceGroupScoped: true } : {}),
            scope: 'general',
            capabilities: canDecide ? grants.operator : ['fleet.read'],
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })

      if (scoped && url.pathname.startsWith('/api/v1/mdm/self-service/'))
        unexpected.push(url.pathname)
      if (url.pathname === requests) {
        const { items } = consoleAnswer(url.pathname, url)
        return route.fulfill({
          json: {
            items: [
              {
                ...items[0],
                state: 'awaiting-approval',
                deliveryId: null,
                decidedByUserId: null,
              },
            ],
            nextCursor: null,
          },
        })
      }
      if (url.pathname.startsWith(requests + '/')) {
        decisions.push(url.pathname.split('/').at(-1))
        return route.fulfill({
          status: decisions.length === 1 ? 403 : 400,
          json: { error: 'invalid-request' },
        })
      }
      if (
        url.pathname === '/api/v1/catalogue/requests' ||
        url.pathname === '/api/v1/catalogue'
      )
        unexpected.push(url.pathname)
      const json = consoleAnswer(url.pathname, url)
      return json === undefined
        ? route.fulfill({ status: 404, json: {} })
        : route.fulfill({ json })
    })
    page.setDefaultTimeout(10000)
    await page.goto(origin + '/software')
    const nav = page.getByRole('navigation', { name: 'Software navigation' })
    await expect(nav).toBeVisible({ timeout: 10000 })
    const link = nav.getByRole('link', { name: 'Requests', exact: true })
    if (await link.isVisible()) await link.click()
    else {
      await nav.getByRole('button', { name: 'More' }).click()
      await page
        .getByRole('menuitem', { name: 'Requests', exact: true })
        .click()
    }
    const table = page.getByRole('table', { name: 'Managed app requests' })
    await expect(table).toContainText('Example Tool')
    await table.getByRole('button', { name: 'Approve' }).click()
    await expect(
      page.getByText(/permission to approve or reject/i),
    ).toBeVisible()
    await table.getByRole('button', { name: 'Reject' }).click()
    const dialog = page.getByRole('dialog')
    await dialog.locator('input').fill('Reason for rejection')
    await dialog.getByRole('button', { name: 'Reject request' }).click()
    await expect(dialog).toContainText('shorter reason')
    assert.deepEqual(decisions, ['approval', 'rejection'])
    canDecide = false
    await page.reload()
    await expect(table).toContainText('Example Tool')
    await expect(table.getByRole('button', { name: 'Approve' })).toHaveCount(0)
    await expect(table.getByRole('button', { name: 'Reject' })).toHaveCount(0)
    scoped = true
    await page.reload()
    await expect(page.getByText('Requests unavailable')).toBeVisible()
    await expect(table).toHaveCount(0)
    assert.deepEqual(unexpected, [])
  },
)

test(
  'fleet-wide self-service request tables show linked Mac names with identifier fallback and filter server-side',
  { timeout: 60000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({ serviceWorkers: 'block' })

    const managedPath = '/api/v1/mdm/self-service/requests'
    const storePath = '/api/v1/mdm/self-service/store-requests'
    const managedCalls = []
    const storeCalls = []

    const namedDevice = '10000000-0000-4000-8000-000000000005'
    const unnamedDevice = '20000000-0000-4000-8000-000000000005'

    await page.route('**/*', (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '11111111-1111-4111-8111-111111111111',
            displayName: 'Fixture reader',
            role: 'custom',
            ownerAuthority: false,
            scope: 'general',
            capabilities: ['fleet.read'],
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })

      if (url.pathname === managedPath) {
        managedCalls.push(url.searchParams.toString())
        const base = consoleAnswer(url.pathname, url).items[0]
        const search = (url.searchParams.get('search') ?? '').toLowerCase()
        const state = url.searchParams.get('state') ?? ''
        const cursor = url.searchParams.get('cursor') ?? ''
        const all = [
          {
            ...base,
            id: '10000000-0000-4000-8000-0000000000a1',
            itemDisplayName: 'Design Studio',
            deviceId: namedDevice,
            deviceDisplayName: 'Studio Mac',
            state: 'awaiting-approval',
            deliveryId: null,
            decidedByUserId: null,
          },
          {
            ...base,
            id: '10000000-0000-4000-8000-0000000000a2',
            itemDisplayName: 'Terminal Tool',
            deviceId: unnamedDevice,
            deviceDisplayName: null,
            state: 'confirmed',
          },
        ].filter((row) => {
          if (
            state === 'awaiting-approval' &&
            row.state !== 'awaiting-approval'
          )
            return false
          if (state === 'other' && row.state === 'awaiting-approval')
            return false
          if (
            search &&
            !row.itemDisplayName.toLowerCase().includes(search) &&
            !(row.deviceDisplayName ?? '').toLowerCase().includes(search)
          )
            return false
          return true
        })
        if (search === '' && state === '' && cursor === '')
          return route.fulfill({
            json: { items: [all[0]], nextCursor: 'next-1' },
          })
        if (search === '' && state === '' && cursor === 'next-1')
          return route.fulfill({ json: { items: [all[1]], nextCursor: null } })
        return route.fulfill({ json: { items: all, nextCursor: null } })
      }
      if (url.pathname === storePath) {
        storeCalls.push(url.searchParams.toString())
        const base = consoleAnswer(url.pathname, url).items[0]
        const search = (url.searchParams.get('search') ?? '').toLowerCase()
        const all = [
          {
            ...base,
            id: '10000000-0000-4000-8000-0000000000b1',
            itemDisplayName: 'Vector App',
            deviceId: namedDevice,
            deviceDisplayName: 'Studio Mac',
          },
          {
            ...base,
            id: '10000000-0000-4000-8000-0000000000b2',
            itemDisplayName: 'Notes App',
            deviceId: unnamedDevice,
            deviceDisplayName: null,
          },
        ].filter(
          (row) =>
            !search ||
            row.itemDisplayName.toLowerCase().includes(search) ||
            (row.deviceDisplayName ?? '').toLowerCase().includes(search),
        )
        return route.fulfill({ json: { items: all, nextCursor: null } })
      }
      const json = consoleAnswer(url.pathname, url)
      return json === undefined
        ? route.fulfill({ status: 404, json: {} })
        : route.fulfill({ json })
    })

    page.setDefaultTimeout(10000)
    await page.goto(origin + '/software/requests')

    const managedTable = page.getByRole('table', {
      name: 'Managed app requests',
    })
    await expect(
      managedTable.getByRole('link', { name: 'Studio Mac' }),
    ).toHaveAttribute('href', `/devices/${namedDevice}`)

    await page
      .getByRole('button', { name: 'Load more managed app requests' })
      .click()
    await expect(
      managedTable.getByRole('link', { name: unnamedDevice }),
    ).toHaveAttribute('href', `/devices/${unnamedDevice}`)

    const storeTable = page.getByRole('table', { name: 'App Store requests' })
    await expect(
      storeTable.getByRole('link', { name: 'Studio Mac' }),
    ).toHaveAttribute('href', `/devices/${namedDevice}`)
    await expect(
      storeTable.getByRole('link', { name: unnamedDevice }),
    ).toHaveAttribute('href', `/devices/${unnamedDevice}`)

    const managedFilters = page.getByRole('region', {
      name: 'Managed app request filters',
    })
    await managedFilters
      .getByLabel('Request state')
      .selectOption('awaiting-approval')
    await expect(managedTable).toContainText('Design Studio')
    await expect(managedTable).not.toContainText('Terminal Tool')

    await managedFilters.getByLabel('Request state').selectOption('other')
    await expect(managedTable).toContainText('Terminal Tool')
    await expect(managedTable).not.toContainText('Design Studio')

    await managedFilters.getByLabel('Request state').selectOption('')
    await managedFilters.getByLabel('Search requests').fill('Studio Mac')
    await expect(managedTable).toContainText('Design Studio')
    await expect(managedTable).not.toContainText('Terminal Tool')

    const storeFilters = page.getByRole('region', {
      name: 'App Store request filters',
    })
    await storeFilters.getByLabel('Search requests').fill('Notes')
    await expect(storeTable).toContainText('Notes App')
    await expect(storeTable).not.toContainText('Vector App')

    assert.ok(managedCalls.includes('state=awaiting-approval'))
    assert.ok(managedCalls.includes('state=other'))
    assert.ok(managedCalls.includes('search=Studio+Mac'))
    assert.ok(storeCalls.includes('search=Notes'))
  },
)

test(
  'changing filters while an approval is in flight refreshes with the current filter',
  { timeout: 60000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({ serviceWorkers: 'block' })

    const managedPath = '/api/v1/mdm/self-service/requests'
    const base = consoleAnswer(managedPath, new URL(origin + managedPath))
      .items[0]
    const pendingRow = {
      ...base,
      id: '10000000-0000-4000-8000-0000000000b1',
      itemDisplayName: 'Design Studio',
      deviceDisplayName: 'Studio Mac',
      state: 'awaiting-approval',
      deliveryId: null,
      decidedByUserId: null,
    }
    const otherRow = {
      ...base,
      id: '10000000-0000-4000-8000-0000000000b2',
      itemDisplayName: 'Terminal Tool',
      deviceDisplayName: 'Build Mac',
      state: 'confirmed',
    }
    let approved = false
    const approvalGate = Promise.withResolvers()
    const managedQueriesAfterApproval = []

    await page.route('**/*', async (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '11111111-1111-4111-8111-111111111111',
            displayName: 'Fixture operator',
            role: 'operator',
            ownerAuthority: false,
            scope: 'general',
            capabilities: grants.operator,
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })
      if (url.pathname === `${managedPath}/${pendingRow.id}/approval`) {
        await approvalGate.promise
        approved = true
        return route.fulfill({
          json: {
            ...pendingRow,
            state: 'queued',
            decidedByUserId: base.decidedByUserId,
            deliveryId: base.deliveryId,
          },
        })
      }
      if (url.pathname === managedPath) {
        if (approved)
          managedQueriesAfterApproval.push(url.searchParams.toString())
        const state = url.searchParams.get('state') ?? ''
        const items =
          state === 'other'
            ? approved
              ? [
                  {
                    ...pendingRow,
                    state: 'queued',
                    decidedByUserId: base.decidedByUserId,
                    deliveryId: base.deliveryId,
                  },
                  otherRow,
                ]
              : [otherRow]
            : state === 'awaiting-approval'
              ? approved
                ? []
                : [pendingRow]
              : [
                  approved
                    ? {
                        ...pendingRow,
                        state: 'queued',
                        decidedByUserId: base.decidedByUserId,
                        deliveryId: base.deliveryId,
                      }
                    : pendingRow,
                  otherRow,
                ]
        return route.fulfill({ json: { items, nextCursor: null } })
      }
      const json = consoleAnswer(url.pathname, url)
      return json === undefined
        ? route.fulfill({ status: 404, json: {} })
        : route.fulfill({ json })
    })

    page.setDefaultTimeout(10000)
    await page.goto(origin + '/software/requests')

    const table = page.getByRole('table', { name: 'Managed app requests' })
    await expect(table).toContainText('Design Studio')

    const approvalSent = page.waitForRequest(
      `${origin}${managedPath}/${pendingRow.id}/approval`,
    )
    await table.getByRole('button', { name: 'Approve' }).click()
    await approvalSent

    const filters = page.getByRole('region', {
      name: 'Managed app request filters',
    })
    await filters.getByLabel('Request state').selectOption('other')
    await expect(table).toContainText('Terminal Tool')
    await expect(table).not.toContainText('Design Studio')

    approvalGate.resolve()
    await expect(table).toContainText('Terminal Tool')
    await expect(table).toContainText('Design Studio')
    assert.deepEqual(managedQueriesAfterApproval, ['state=other'])
  },
)
