import { verifiedMacResponse } from '../../../test/fixtures/verified-mac.mjs'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { ownerReadResponseFixtures } from '../../../e2e/fixtures/owner-device-fixture.ts'

const {
  getDevice: deviceDetail,
  getMDMEnrolment: enrolmentDetail,
  listDevices,
  'ade.list': adeList,
  'ade.detail': adeDetail,
} = ownerReadResponseFixtures

const [deviceRow] = listDevices.items
const agent = {
  ...deviceRow,
  name: 'Fixture agent Mac',
  ddmFacts: null,
}
const adeQuery = 'FIXTURE-ADE'
const dual = {
  ...deviceRow,
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Fixture dual Mac',
  facts: { ...deviceRow.facts, serialNumber: `${adeQuery}-DUAL` },
  mdmEnrolment: {
    status: 'enrolled',
    supervised: true,
    enrolmentId: deviceRow.ddmFacts.enrolmentId,
  },
}
const mdmQuery = 'FIXTURE-MDM'
const unfilteredMDM = {
  ...enrolmentDetail.enrolment,
  deviceName: 'Fixture managed iPhone',
}
const firstMDM = {
  ...unfilteredMDM,
  enrolmentId: '33333333-3333-4333-8333-333333333333',
  deviceName: 'Fixture waiting iPhone',
  serialNumber: `${mdmQuery}-FIRST`,
}
const mdm = {
  ...firstMDM,
  enrolmentId: '44444444-4444-4444-8444-444444444444',
  deviceName: 'Fixture second-page iPhone',
  serialNumber: `${mdmQuery}-LATE`,
}
const pendingSerial = `${adeQuery}-AWAIT`
const pendingADE = {
  ...adeDetail.device,
  id: Buffer.from(pendingSerial).toString('base64url'),
  serial: pendingSerial,
  enrollment: {
    ...adeDetail.device.enrollment,
    state: 'pending',
    active: null,
  },
}
const unfilteredADE = adeList.devices[2]
// An ADE history row also matches the query. Only its exact enrolment link
// lets search suppress the duplicate in favour of the dual-channel Mac.
const linkedADE = {
  ...pendingADE,
  id: Buffer.from(dual.facts.serialNumber).toString('base64url'),
  serial: dual.facts.serialNumber,
  enrollment: {
    state: 'history',
    active: null,
    pending: null,
    history: [
      {
        state: 'superseded',
        at: adeList.asOf,
        enrolmentId: dual.ddmFacts.enrolmentId,
      },
    ],
  },
}
const records = [
  {
    name: agent.name,
    query: agent.name,
    path: `/devices/${agent.id}`,
    rowKey: `agent:${agent.id}`,
    channels: ['BrewMDM agent'],
  },
  {
    name: mdm.deviceName,
    query: mdmQuery,
    path: `/devices/enrolments/${mdm.enrolmentId}`,
    rowKey: `mdm:${mdm.enrolmentId}`,
    channels: ['MDM'],
  },
  {
    name: dual.name,
    query: adeQuery,
    path: `/devices/${dual.id}`,
    rowKey: `agent:${dual.id}`,
    channels: ['BrewMDM agent', 'MDM'],
  },
  {
    name: pendingADE.serial,
    query: adeQuery,
    path: `/devices/automated/${pendingADE.id}`,
    rowKey: `ade:${pendingADE.id}`,
    channels: ['ADE pending'],
  },
]

const session = {
  authenticated: true,
  userId: '55555555-5555-4555-8555-555555555555',
  displayName: 'Fixture operator',
  role: 'operator',
  ownerAuthority: false,
  scope: 'general',
  capabilities: ['fleet.read'],
  idleExpiresAt: '2099-01-01T01:00:00Z',
  absoluteExpiresAt: '2099-01-01T02:00:00Z',
}

test(
  'Devices and global search open the same late MDM, awaiting ADE and correlated records',
  { timeout: 60_000 },
  async () => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 900 },
        reducedMotion: 'reduce',
      })
      const page = await context.newPage()
      const detailFor = (device) => ({
        ...deviceDetail,
        ...device,
      })
      const details = new Map([
        [`/api/v1/devices/${agent.id}`, detailFor(agent)],
        [`/api/v1/devices/${dual.id}`, detailFor(dual)],
        [
          `/api/v1/mdm/enrolments/${mdm.enrolmentId}`,
          { ...enrolmentDetail, enrolment: mdm },
        ],
        [
          `/api/v1/mdm/ade-devices/${pendingADE.id}`,
          { ...adeDetail, device: pendingADE },
        ],
      ])
      // Hold back page two until each surface displays a partial result.
      let mdmContinuationAvailable = false
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort()
        if (request.isNavigationRequest()) {
          // Sign-in sets this cookie before the console first reads its session.
          const response = await route.fetch()
          return route.fulfill({
            response,
            headers: {
              ...response.headers(),
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
          })
        }
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (request.method() !== 'GET') return route.abort()
        const pair = verifiedMacResponse(
          url,
          dual.id,
          dual.mdmEnrolment.enrolmentId,
        )
        if (pair) return route.fulfill({ json: pair })
        const search = url.searchParams.get('search')?.toLowerCase() ?? ''
        const cursor = url.searchParams.get('cursor')
        const matches = (...values) =>
          values.some((value) => value?.toLowerCase().includes(search))
        switch (url.pathname) {
          case '/api/v1/session':
            return route.fulfill({ json: session })
          case '/api/v1/devices':
            return route.fulfill({
              json: {
                ...listDevices,
                items: [agent, dual].filter(({ name, facts }) =>
                  matches(name, facts.serialNumber),
                ),
              },
            })
          case '/api/v1/mdm/enrolments': {
            // This API excludes correlated agent enrolments. Filter before
            // paging; its cursor is the last enrolment ID from the prior page.
            const enrolments = [unfilteredMDM, firstMDM, mdm].filter(
              ({ deviceName, serialNumber }) =>
                matches(deviceName, serialNumber),
            )
            const start =
              cursor === null
                ? 0
                : enrolments.findIndex(
                    ({ enrolmentId }) => enrolmentId === cursor,
                  ) + 1
            if (cursor !== null && (start === 0 || start === enrolments.length))
              return route.fulfill({ status: 400 })
            if (cursor !== null && !mdmContinuationAvailable)
              return route.fulfill({ status: 503 })
            return route.fulfill({
              json: {
                enrolments: enrolments.slice(start, start + 1),
                nextCursor:
                  start + 1 < enrolments.length
                    ? enrolments[start].enrolmentId
                    : null,
              },
            })
          }
          case '/api/v1/mdm/ade-devices':
            return route.fulfill({
              json: {
                ...adeList,
                devices: [pendingADE, linkedADE, unfilteredADE].filter(
                  ({ serial, model }) => matches(serial, model),
                ),
              },
            })
          default: {
            const json = details.get(url.pathname)
            return json === undefined
              ? route.fulfill({ status: 404 })
              : route.fulfill({ json })
          }
        }
      })
      await page.goto(origin)
      const list = page.getByRole('table', { name: 'All devices' })
      const main = page.getByRole('main')
      const palette = page.getByRole('dialog', { name: 'Search BrewMDM' })
      const devices = page
        .getByRole('complementary')
        .getByRole('navigation')
        .getByRole('link', { name: 'Devices', exact: true })
      const rowLink = (name) => list.getByRole('link', { name, exact: true })
      const option = (name) =>
        palette.getByRole('option').filter({
          has: page.getByText(name, { exact: true }),
        })
      const tabs = main.getByRole('navigation', { name: 'Device record tabs' })
      const software = tabs.getByRole('link', { name: 'Software', exact: true })
      await devices.click()
      for (const name of [
        agent.name,
        dual.name,
        unfilteredMDM.deviceName,
        unfilteredADE.serial,
      ]) {
        await expect(rowLink(name)).toHaveCount(1)
      }
      for (const { name, query, path, rowKey, channels } of records) {
        const link = rowLink(name)
        const header = main.locator('header').filter({
          has: page.getByRole('heading', { level: 1, name, exact: true }),
        })
        async function checkRecord(returnTo) {
          async function checkTabURL(tab) {
            const params = new URLSearchParams({ tab })
            if (returnTo !== undefined) params.set('returnTo', returnTo)
            params.sort()
            await expect(page).toHaveURL((url) => {
              const actual = new URLSearchParams(url.search)
              actual.sort()
              return (
                url.origin === origin &&
                url.pathname === path &&
                url.hash === '' &&
                actual.toString() === params.toString()
              )
            })
            const back = header.getByRole('link', {
              name: 'Back to results',
              exact: true,
            })
            if (returnTo === undefined) await expect(back).toHaveCount(0)
            else await expect(back).toHaveAttribute('href', returnTo)
          }

          await expect(header).toBeVisible()
          await checkTabURL('overview')
          if (name === dual.name)
            await expect(
              header
                .getByRole('list', { name: 'Connections' })
                .getByRole('listitem'),
            ).toHaveText(channels)
          for (const channel of channels) {
            await expect(
              header.getByText(channel, { exact: true }),
            ).toBeVisible()
          }
          await expect(
            tabs.getByRole('link', { name: 'Overview' }),
          ).toHaveAttribute('aria-current', 'page')
          if (name === mdm.deviceName) {
            await expect(
              header.getByText('Active', { exact: true }),
            ).toBeVisible()
            const contact = header.getByText(/MDM device channel contact:/u)
            await expect(contact.locator('time')).toHaveAttribute(
              'datetime',
              new Date(mdm.lastSeenAt).toISOString(),
            )
            await software.click()
            await checkTabURL('software')
            await expect(
              main
                .getByRole('table', { name: 'Installed application entries' })
                .getByText('Example Managed', { exact: true }),
            ).toBeVisible()
          } else if (name === pendingADE.serial) {
            await expect(
              main.getByRole('heading', {
                name: 'Assigned · enrolment pending',
              }),
            ).toBeVisible()
            const sync = header.getByText(/ADE sync, not device contact/u)
            await expect(sync.locator('time')).toHaveAttribute(
              'datetime',
              new Date(adeDetail.sync.completedAt).toISOString(),
            )
            await software.click()
            await checkTabURL('software')
            await expect(
              main.getByRole('heading', {
                name: 'Software is not available yet',
              }),
            ).toBeVisible()
          }
        }

        await main
          .getByRole('searchbox', { name: 'Search', exact: true })
          .fill(query)
        await expect(page).toHaveURL(
          (url) => url.searchParams.get('search') === query,
        )
        if (query === mdmQuery) {
          await expect(rowLink(firstMDM.deviceName)).toBeVisible()
          await expect(link).toHaveCount(0)
          await main
            .getByRole('button', { name: 'Load more MDM-only devices' })
            .click()
          const partial = main.getByRole('status').filter({
            hasText: 'More MDM-only devices could not be loaded',
          })
          await expect(partial).toBeVisible()
          await expect(rowLink(firstMDM.deviceName)).toBeVisible()
          mdmContinuationAvailable = true
          await partial.getByRole('button', { name: 'Try again' }).click()
          await expect(partial).toHaveCount(0)
        } else if (query === adeQuery) {
          // The pending row shows that ADE has answered before we check for
          // the absence of the correlated Mac's second row.
          await expect(rowLink(pendingADE.serial)).toBeVisible()
          await expect(rowLink(dual.name)).toHaveCount(1)
          await expect(rowLink(linkedADE.serial)).toHaveCount(0)
          await expect(rowLink(unfilteredADE.serial)).toHaveCount(0)
          await expect(rowLink(agent.name)).toHaveCount(0)
        }
        await expect(link).toHaveCount(1)
        // The filtered inventory address is carried by the row link itself
        // so it can return to the source page and row when opened in a new tab.
        const filters = new URLSearchParams({ search: query })
        if (query === mdmQuery) filters.set('mdmPages', '2')
        const returnTo = `/devices?${filters}#fleet-row-${encodeURIComponent(rowKey)}`
        await expect(link).toHaveAttribute(
          'href',
          `${path}?${new URLSearchParams({ returnTo })}`,
        )
        await link.click()
        await checkRecord(returnTo)
        await devices.click()

        mdmContinuationAvailable = false
        await page.getByRole('button', { name: /^Search /u }).click()
        await palette.getByRole('combobox').fill(query)
        const result = option(name)
        if (query === mdmQuery) {
          const status = palette.getByRole('status')
          await expect(status).toContainText('Some results may be missing')
          await expect(option(firstMDM.deviceName)).toBeVisible()
          await palette.getByRole('combobox').press('ArrowUp')
          const selected = palette.getByRole('option', { selected: true })
          await expect(selected).toContainText(firstMDM.deviceName)
          await expect(result).toHaveCount(0)
          mdmContinuationAvailable = true
          await palette
            .getByRole('button', { name: 'Retry device search' })
            .click()
          // The fixture still withholds the other search sources. Recover the
          // device page without replacing the selection or retrying them.
          await expect(status).toContainText('Some results may be missing')
          await expect(result).toBeVisible()
          await expect(selected).toContainText(firstMDM.deviceName)
        } else if (query === adeQuery) {
          await expect(option(pendingADE.serial)).toBeVisible()
          await expect(option(dual.name)).toHaveCount(1)
          await expect(option(linkedADE.serial)).toHaveCount(0)
          await expect(option(unfilteredADE.serial)).toHaveCount(0)
          await expect(option(agent.name)).toHaveCount(0)
        }
        await expect(result).toHaveCount(1)
        await result.click()
        await checkRecord()
        await devices.click()
      }
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
