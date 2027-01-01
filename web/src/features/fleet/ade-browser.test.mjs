// Local isolated ADE surface harness; does not attest root application navigation or backend capture.
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { chromium, expect } from '@playwright/test'
import {
  createBudget,
  fixtureLink,
  loadFixture,
  startFixtureServer,
} from './ade-browser-harness.mjs'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
const fixture = JSON.parse(
  await readFile(new URL('./ade-page.fixture.json', import.meta.url), 'utf8'),
)
const testTimeout = 60000
// Run `body` against a fresh fixture server and page; `budget` is what remains of the
// test's own timeout for the waits that must outlast a loaded host.
async function withFixture(body) {
  const budget = createBudget(testTimeout)
  const { server, url } = await startFixtureServer()
  let browser
  try {
    browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    await body(await browser.newPage(), url, budget)
  } finally {
    await browser?.close()
    await server.close()
  }
}
test(
  'browser: ADE token onboarding from Automated',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url, budget) => {
      const within = () => ({ timeout: budget() })
      const sessionId = '11111111-1111-4111-8111-111111111111'
      const start = {
        sessionId,
        mode: 'initial',
        certificatePem: 'synthetic public certificate',
        baseVersion: null,
        inventoryStale: false,
        priorKeyIncident: null,
      }
      const preview = {
        candidateId: '22222222-2222-4222-8222-222222222222',
        deadline: '2099-01-01T00:00:00Z',
        serverUUID: 'fixture-server',
        serverName: 'Fixture service',
        expiresAt: '2099-02-01T00:00:00Z',
        accountHint: 'fixture account',
        accountHintChanged: true,
      }
      let pending = null
      let installed = false
      let refused = true
      const posts = []
      await page.route('**/api/v1/**', async (route) => {
        const request = route.request()
        const path = new URL(request.url()).pathname
        if (path.endsWith('/ade-devices'))
          return route.fulfill({ json: { ...fixture, fleetNoProfileCount: 0 } })
        if (!path.startsWith('/api/v1/mdm/ade/onboarding'))
          return route.fulfill({ status: 404, json: {} })
        expect(request.headers()['x-csrf-token']).toBe('synthetic-browser-csrf')
        if (request.method() === 'GET')
          return route.fulfill({
            json: {
              state: installed
                ? 'configured'
                : pending
                  ? 'pending'
                  : 'not-configured',
              activeVersion: installed ? sessionId : null,
              serverUUID: installed ? preview.serverUUID : null,
              serverName: installed ? preview.serverName : null,
              expiresAt: installed ? preview.expiresAt : null,
              accountHint: installed ? preview.accountHint : null,
              pending,
              candidate: null,
              inventoryStale: installed,
              renewalRequired: false,
              keyRotationRequired: false,
            },
          })
        expect(request.headers()['idempotency-key']).toBeTruthy()
        posts.push(request.postDataJSON())
        if (path.endsWith('/start')) {
          pending = start
          return route.fulfill({ json: start })
        }
        if (path.endsWith(`/${sessionId}/validate`)) {
          if (refused) {
            refused = false
            return route.fulfill({
              status: 400,
              json: { error: 'upload-invalid', detail: 'private-marker' },
            })
          }
          return route.fulfill({ json: preview })
        }
        if (path.endsWith(`/${sessionId}/activate`)) {
          installed = true
          pending = null
          return route.fulfill({ status: 204 })
        }
        return route.fulfill({ status: 404, json: {} })
      })
      await loadFixture(page, url, { budget })
      await fixtureLink(page).click(within())
      const button = (name) => page.getByRole('button', { name, exact: true })
      await button('Manage ADE token').click(within())
      await button('Create certificate').click(within())
      await expect(
        page.getByRole('link', { name: 'Download certificate' }),
      ).toHaveAttribute('download', /\.pem$/, within())
      const upload = async () => {
        await page
          .getByLabel('Server token (.p7m)', { exact: true })
          .setInputFiles(
            {
              name: 'fixture.p7m',
              mimeType: 'application/octet-stream',
              buffer: Buffer.from([0, 255, 128]),
            },
            within(),
          )
        await button('Check token').click(within())
      }
      await upload()
      await expect(page.getByText(/Could not check the token/)).toBeVisible(
        within(),
      )
      await expect(page.getByText(/private-marker|AP\+A/)).toHaveCount(
        0,
        within(),
      )
      await upload()
      await expect(
        page.getByText('Fixture service', { exact: true }),
      ).toBeVisible(within())
      await expect(button('Activate token')).toBeDisabled(within())
      await page
        .getByLabel('I confirm the Apple Account change')
        .check(within())
      await button('Activate token').click(within())
      await expect(button('Renew token')).toBeVisible(within())
      expect(posts).toEqual([
        { mode: 'initial' },
        { p7m: 'AP+A' },
        { p7m: 'AP+A' },
        {
          candidateId: preview.candidateId,
          expectedServerUUID: preview.serverUUID,
          acknowledgeAccountHintChange: true,
        },
      ])
      await loadFixture(page, `${url}?reader`, { budget })
      await fixtureLink(page).click(within())
      await expect(
        page.getByRole('heading', { name: 'Automated', level: 1 }),
      ).toBeVisible(within())
      await expect(button('Manage ADE token')).toHaveCount(0, within())
    }),
)

test(
  'browser: isolated ADE list to detail, active plus pending, linked panel and shared failures',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url, budget) => {
      const within = () => ({ timeout: budget() })
      let mode = 'observed'
      const refusedAt = '2026-10-21T11:58:42.000Z'
      const refusals = {
        ACTIVE: { stage: 'scep', cause: 'bridge-expired', refusedAt },
        PENDING: {
          stage: 'enroll',
          cause: 'assignment-platform-mismatch',
          refusedAt,
        },
      }
      const observedDevices = fixture.devices.map((device) => {
        const lastRefusal = refusals[device.serial]
        return lastRefusal ? { ...device, lastRefusal } : device
      })
      const initialRead = Promise.withResolvers()
      await page.route('**/api/v1/**', async (route) => {
        const { pathname: path, searchParams } = new URL(route.request().url())
        if (searchParams.get('view') === 'filtered') await initialRead.promise
        if (mode === 'error') return route.fulfill({ status: 503, json: {} })
        const base = {
          ...fixture,
          devices: mode === 'observed' ? observedDevices : [],
          status: mode === 'no-token' ? 'no-token' : 'observed',
          sync:
            mode === 'no-token'
              ? { status: 'unknown', startedAt: null, completedAt: null }
              : fixture.sync,
        }
        if (path.startsWith('/api/v1/mdm/ade-devices/')) {
          const { devices, nextCursor: _nextCursor, ...detail } = base
          return route.fulfill({
            json: {
              ...detail,
              device:
                devices.find((d) => d.id === path.split('/').at(-1)) ?? null,
            },
          })
        }
        return route.fulfill({
          json:
            searchParams.get('view') === 'filtered'
              ? {
                  ...base,
                  fleetNoProfileCount:
                    mode === 'no-token' ? null : mode === 'observed' ? 2 : 0,
                }
              : base,
        })
      })
      await loadFixture(page, url, { budget })
      await fixtureLink(page).click(within())
      try {
        await expect(
          page.getByRole('heading', { name: 'Automated', exact: true }),
        ).toBeVisible(within())
        await expect(
          page.getByRole('status', { name: 'Loading ADE observations' }),
        ).toHaveAttribute('aria-busy', 'true', within())
        await expect(
          page.getByRole('searchbox', { name: 'Search by serial number' }),
        ).toBeVisible(within())
      } finally {
        initialRead.resolve()
      }
      await page
        .getByRole('link', { name: 'ACTIVE', exact: true })
        .click(within())
      await expect(
        page.getByRole('heading', { name: 'ACTIVE', exact: true, level: 1 }),
      ).toBeVisible(within())
      await expect(
        page.getByRole('navigation', { name: 'Device record tabs' }),
      ).toBeVisible(within())
      await expect(
        page.getByRole('region', { name: 'Active ADE enrolment' }),
      ).toBeVisible(within())
      await expect(
        page.getByRole('region', { name: 'Enrolment pending' }),
      ).toBeVisible(within())
      const guidance = (text) => page.getByText(text)
      const expired = guidance(/reservation as expired.*check.*newer activity/i)
      const mismatch = guidance(
        /could not match the assigned profile.*check.*selected ADE profile/i,
      )
      const diagnostic = (stageAndCode) =>
        page.getByText(`Last ADE refusal: ${stageAndCode}`, { exact: false })
      await expect(
        diagnostic('SCEP · bridge-expired').locator('time'),
      ).toHaveAttribute('datetime', refusedAt, within())
      await expect(expired).toBeVisible(within())
      await expect(mismatch).toHaveCount(0, within())
      const openRecord = async (serial) => {
        await page
          .getByRole('link', { name: 'All ADE devices' })
          .click(within())
        await page
          .getByRole('link', { name: serial, exact: true })
          .click(within())
        await expect(
          page.getByRole('heading', { name: serial, exact: true, level: 1 }),
        ).toBeVisible(within())
      }
      await openRecord('PENDING')
      await expect(
        diagnostic('Enrolment · assignment-platform-mismatch').locator('time'),
      ).toHaveAttribute('datetime', refusedAt, within())
      await expect(mismatch).toBeVisible(within())
      await expect(expired).toHaveCount(0, within())
      await openRecord('UNKNOWN')
      await expect(page.getByText(/Last ADE refusal:/)).toHaveCount(0, within())
      await expect(expired).toHaveCount(0, within())
      await expect(mismatch).toHaveCount(0, within())
      await page.getByRole('link', { name: 'Linked ADE panel' }).click(within())
      await expect(
        page.getByRole('heading', { name: 'ADE observations', exact: true }),
      ).toBeVisible(within())
      await expect(
        page.getByRole('link', { name: 'PENDING', exact: true }),
      ).toBeVisible(within())
      for (const [state, text] of [
        ['empty', 'No ADE records yet'],
        ['no-token', 'No ADE token registered yet'],
        ['error', 'The ADE observations could not be loaded'],
      ]) {
        mode = state
        await loadFixture(page, url, { budget })
        await fixtureLink(page).click(within())
        await expect(page.getByText(text, { exact: true })).toBeVisible(
          within(),
        )
        await expect(
          page.getByRole('checkbox', { name: /No profile \(\d+\)/ }),
        ).toHaveCount(state === 'empty' ? 1 : 0, within())
        if (state === 'empty')
          await expect(
            page.getByRole('checkbox', { name: 'No profile (0)' }),
          ).toBeVisible(within())
      }
      mode = 'observed'
      await page.getByRole('button', { name: 'Try again' }).click(within())
      await expect(
        page.getByRole('link', { name: 'ACTIVE', exact: true }),
      ).toBeVisible(within())
      console.log(
        'isolated browser: list→detail, active+pending, linked panel, empty/no-token/503 and retry passed; root navigation NOT covered',
      )
    }),
)
test(
  'browser: typed ADE Software opens only the authorised exact active enrolment in place',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url, budget) => {
      const within = () => ({ timeout: budget() })
      const [active, , pending] = fixture.devices
      const enrolmentId = active.enrollment.active.enrolmentId
      const detail = JSON.parse(
        await readFile(
          new URL(
            '../../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json',
            import.meta.url,
          ),
          'utf8',
        ),
      )
      const returnTo = '/compliance/device-posture?group=fixture#results'
      const search = new URLSearchParams({ tab: 'software', returnTo })
      const softwareHref = (id) =>
        `/devices/automated/${id}?${search}#software-evidence`
      const open = (entry) =>
        loadFixture(page, `${url}?${new URLSearchParams({ entry })}`, {
          budget,
        })
      await page.addInitScript((fixtureOrigin) => {
        if (window.location.origin !== fixtureOrigin) return
        document.cookie =
          '__Host-brewmdm-csrf=synthetic-browser-csrf; Path=/; Secure; SameSite=Strict'
      }, new URL(url).origin)
      let mode = 'exact'
      const mdmReads = []
      const adeModelReads = []
      const storeReads = []
      const replacement = '08888888-8888-4888-8888-888888888888'
      const selected = () =>
        mode === 'replacement' ? replacement : enrolmentId
      const bundle = 'app.example.exact-store'
      await page.route('**/api/v1/**', async (route) => {
        const { pathname, searchParams } = new URL(route.request().url())
        if (pathname === '/api/v1/mdm/apps-catalogue/installs') {
          const id = searchParams.get('enrolmentId')
          storeReads.push(id)
          if (id !== selected()) return route.fulfill({ status: 404, json: {} })
          const assignments = ['covered', 'withdrawn'].includes(mode)
            ? [
                {
                  unitId: '09999999-9999-4999-8999-999999999999',
                  adamId: '123456',
                  pricingParam: 'STDQ',
                  installMode: 'Required',
                  bundleIdentifier: bundle,
                  coverage: mode,
                  allocation: 'assigned',
                  allocationAt: fixture.asOf,
                  observation:
                    mode === 'covered'
                      ? { source: 'inventory', at: fixture.asOf }
                      : null,
                },
              ]
            : mode === 'replacement'
              ? []
              : undefined
          return route.fulfill({
            json: { asOf: fixture.asOf, installs: [], assignments },
          })
        }
        if (pathname.startsWith('/api/v1/mdm/ade-devices/')) {
          if (mode === 'ade-unreadable')
            return route.fulfill({ status: 503, json: {} })
          const device = fixture.devices.find(
            (item) => item.id === pathname.split('/').at(-1),
          )
          return route.fulfill({
            json: {
              status: fixture.status,
              asOf: fixture.asOf,
              sync: fixture.sync,
              device:
                mode === 'conflict'
                  ? {
                      ...device,
                      enrollment: {
                        state: 'conflict',
                        active: null,
                        pending: null,
                        history: [],
                      },
                    }
                  : mode === 'replacement'
                    ? {
                        ...device,
                        enrollment: {
                          ...device.enrollment,
                          active: {
                            ...device.enrollment.active,
                            enrolmentId: replacement,
                          },
                        },
                      }
                    : device,
            },
          })
        }
        const enrolment = pathname.match(
          /^\/api\/v1\/mdm\/enrolments\/([^/]+)(\/ade)?$/u,
        )
        if (enrolment?.[2] === '/ade') {
          const [, id] = enrolment
          adeModelReads.push(id)
          if (id !== enrolmentId || mode !== 'exact')
            return route.fulfill({ status: 404, json: {} })
          return route.fulfill({
            json: {
              ...fixture,
              devices: [{ ...active, model: 'Fixture ADE iPhone' }],
              nextCursor: null,
            },
          })
        }
        if (enrolment !== null) {
          mdmReads.push(enrolment[1])
          if (mode === 'denied') return route.fulfill({ status: 403, json: {} })
          return route.fulfill({
            json: {
              ...detail,
              enrolment: {
                ...detail.enrolment,
                enrolmentId:
                  mode === 'mismatch'
                    ? active.enrollment.history[0].enrolmentId
                    : selected(),
                state: mode === 'inactive' ? 'retired' : 'active',
              },
              ...(mode === 'inactive'
                ? {
                    channelHold: null,
                    actions: detail.actions.map(({ action }) => ({
                      action,
                      available: false,
                      reason: 'Enrolment is retired.',
                    })),
                    inventory: { status: 'unavailable', items: [] },
                    installedApplications: {
                      status: 'unavailable',
                      observedAt: null,
                      observedCount: 0,
                      items: [],
                    },
                    certificates: {
                      ...detail.certificates,
                      status: 'unavailable',
                      evaluatedAt: null,
                      truncated: false,
                      items: [],
                    },
                  }
                : {}),
            },
          })
        }
        return route.fulfill({ status: 404, json: {} })
      })

      // Establish that this wire fixture renders on the typed MDM record first.
      const installed = page
        .getByText('Example Managed', { exact: true })
        .first()
      await open(`/devices/enrolments/${enrolmentId}?tab=software`)
      await expect(installed).toBeVisible(within())
      await expect(page.locator('.device-record__subtitle')).toContainText(
        'Fixture ADE iPhone',
        within(),
      )
      await open(softwareHref(active.id))
      const intermediate = page.getByRole('link', {
        name: 'Open enrolment record',
      })
      await expect(intermediate.or(installed).first()).toBeVisible(within())
      expect(
        await intermediate.count(),
        'Software must not stop at Open enrolment record',
      ).toBe(0)
      await expect(installed).toBeVisible(within())
      await expect(
        page.getByText(
          /No Apps and Books install outcome is recorded for this device yet/,
        ),
      ).toBeVisible(within())
      expect(mdmReads).toEqual([enrolmentId, enrolmentId])
      await expect(page).toHaveURL(
        new URL(softwareHref(active.id), url).href,
        within(),
      )
      const tabs = page.getByRole('navigation', { name: 'Device record tabs' })
      await expect(
        tabs.getByRole('link', { name: 'Software' }),
      ).toHaveAttribute('aria-current', 'page', within())
      await tabs.getByRole('link', { name: 'Overview' }).click(within())
      await expect(
        page.getByRole('region', { name: 'Active ADE enrolment' }),
      ).toBeVisible(within())
      await expect(
        page.getByRole('region', { name: 'Enrolment pending' }),
      ).toBeVisible(within())
      await expect(
        page.getByText('Signed CheckOut (ADE bridge history)'),
      ).toBeVisible(within())
      await page.getByRole('link', { name: 'Back to results' }).click(within())
      await expect(page).toHaveURL(new URL(returnTo, url).href, within())
      await expect(
        page.getByRole('heading', { name: 'Device posture results' }),
      ).toBeVisible(within())

      // Keep both initial deep links above as full document loads. For
      // the remaining responses, remount the same routes from scratch.
      const remount = (id) =>
        page.evaluate(
          (entry) => window.remountADERecord(entry),
          softwareHref(id),
        )
      const readsBeforeRefusals = mdmReads.length
      for (const [state, id, message] of [
        ['exact', pending.id, 'Software is not available yet'],
        [
          'conflict',
          active.id,
          'This ADE snapshot does not identify an exact active enrolment for Software. See Overview for the ADE observations.',
        ],
        [
          'ade-unreadable',
          active.id,
          'The ADE observations could not be loaded',
        ],
      ]) {
        mode = state
        await remount(id)
        await expect(page.getByText(message, { exact: true })).toBeVisible(
          within(),
        )
        await expect(installed).toHaveCount(0, within())
      }
      expect(mdmReads.slice(readsBeforeRefusals)).toEqual([])
      for (const [state, message] of [
        ['denied', /This session is not permitted to read this data/],
        ['mismatch', 'The enrolment software could not be loaded'],
        [
          'inactive',
          'The linked enrolment is no longer confirmed as active in MDM.',
        ],
      ]) {
        mode = state
        await remount(active.id)
        await expect(page.getByText(message, { exact: true })).toBeVisible(
          within(),
        )
        await expect(installed).toHaveCount(0, within())
        await expect(intermediate).toHaveCount(0, within())
        await expect(page).toHaveURL(
          new URL(softwareHref(active.id), url).href,
          within(),
        )
      }
      expect(mdmReads.slice(readsBeforeRefusals)).toEqual([
        enrolmentId,
        enrolmentId,
        enrolmentId,
      ])
      const beforeStoreStatus = storeReads.length
      const app = page.getByRole('row').filter({ hasText: bundle })
      mode = 'covered'
      await remount(active.id)
      await expect(app).toContainText('Covered', within())
      await expect(app).toContainText('Licence assignment recorded', within())
      await expect(app).toContainText(
        'Observed in installed application inventory',
        within(),
      )
      mode = 'withdrawn'
      await remount(active.id)
      await expect(app).toContainText('Withdrawn', within())
      await expect(app).toContainText('Licence assignment recorded', within())
      await expect(app).toContainText('Installation unknown', within())
      mode = 'replacement'
      await remount(active.id)
      await expect(
        page.getByText(/No Apps and Books install outcome is recorded/),
      ).toBeVisible(within())
      await expect(app).toHaveCount(0, within())
      expect(storeReads.slice(beforeStoreStatus)).toEqual([
        enrolmentId,
        enrolmentId,
        replacement,
      ])
      // The native record alone asks for the hardware snapshot, by exact
      // enrolment. It is separate from the Software detail and store reads.
      expect(adeModelReads).toEqual([enrolmentId])
    }),
)

test(
  'browser: Automated searches across pages and keeps the fleet count on empty results',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url, budget) => {
      const within = () => ({ timeout: budget() })
      const [active, departed, pending, unprofiled] = fixture.devices
      const removed = { ...departed, profileUuid: 'previous-profile' }
      const exact = {
        ...pending,
        model: 'Fixture model',
        profileUuid: 'fixture-profile',
      }
      const requests = []
      const delayed = Promise.withResolvers()
      await page.route('**/api/v1/mdm/ade-devices**', async (route) => {
        const query = new URL(route.request().url()).searchParams
        const cursor = query.get('cursor')
        const serial = query.get('serial')
        const profile = query.get('profile')
        requests.push(Object.fromEntries(query))
        if (serial === 'held') {
          await delayed.promise
          return route.fulfill({ json: { ...fixture, fleetNoProfileCount: 5 } })
        }
        let devices = [active, removed, pending]
        if (serial === 'missing') devices = []
        else if (serial === 'unKn') devices = [unprofiled]
        else if (profile === 'none') devices = cursor ? [unprofiled] : [removed]
        else if (profile === `profile:${exact.profileUuid}`) devices = [exact]
        return route.fulfill({
          json: {
            ...fixture,
            sync: { ...fixture.sync, status: 'stale' },
            devices,
            nextCursor: serial || cursor ? null : (devices.at(-1)?.id ?? null),
            ...(query.get('view') === 'filtered'
              ? { fleetNoProfileCount: 2 }
              : {}),
          },
        })
      })
      await loadFixture(page, `${url}?reader`, { budget })
      await fixtureLink(page).click(within())
      const serial = (name) => page.getByRole('link', { name, exact: true })
      await expect(serial('ACTIVE')).toBeVisible(within())
      await expect(page.getByText(/Local sync: stale/)).toBeVisible(within())
      await expect(
        page.getByRole('button', { name: 'Assign profile' }),
      ).toHaveCount(0)
      const noProfile = page.getByRole('checkbox', { name: 'No profile (2)' })
      await expect(noProfile).toBeVisible(within())
      await expect(serial('UNKNOWN')).toHaveCount(0, within())
      const apply = () =>
        page.getByRole('button', { name: 'Apply filters' }).click(within())
      await noProfile.check(within())
      await apply()
      await expect(serial('DELETED')).toBeVisible(within())
      const next = page.waitForRequest((request) => {
        const query = new URL(request.url()).searchParams
        return query.get('profile') === 'none' && query.has('cursor')
      }, within())
      await page.getByRole('link', { name: 'Next ADE records' }).click(within())
      await next
      await expect(serial('UNKNOWN')).toBeVisible(within())
      await page.getByRole('button', { name: 'Clear filters' }).click(within())
      await expect(serial('ACTIVE')).toBeVisible(within())
      const search = page.getByRole('searchbox', {
        name: 'Search by serial number',
      })
      const beforeSearch = requests.length
      await search.fill('  unKn ', within())
      const searchRequest = page.waitForRequest((request) => {
        const query = new URL(request.url()).searchParams
        return query.get('serial') === 'unKn' && !query.has('cursor')
      }, within())
      await apply()
      await searchRequest
      await expect(serial('UNKNOWN')).toBeVisible(within())
      await expect(search).toHaveValue('  unKn ', within())
      await expect(serial('PENDING')).toHaveCount(0, within())
      expect(requests.slice(beforeSearch)).toEqual([
        { view: 'filtered', serial: 'unKn' },
      ])
      const heldRequest = page.waitForRequest(
        (request) =>
          new URL(request.url()).searchParams.get('serial') === 'held',
        within(),
      )
      await search.fill('held', within())
      await apply()
      await heldRequest
      await expect(noProfile).toHaveCount(0, within())
      await search.fill('missing', within())
      await apply()
      await expect(
        page.getByText('No ADE records match the filters.'),
      ).toBeVisible(within())
      await expect(noProfile).toBeVisible(within())
      const heldResponse = page.waitForResponse(
        (response) =>
          new URL(response.url()).searchParams.get('serial') === 'held',
        within(),
      )
      delayed.resolve()
      await (await heldResponse).finished()
      await page.evaluate(
        () =>
          new Promise((resolve) =>
            requestAnimationFrame(() => requestAnimationFrame(resolve)),
          ),
      )
      await expect(noProfile).toBeVisible(within())
      await expect(serial('ACTIVE')).toHaveCount(0, within())
      await search.fill('', within())
      await page
        .getByRole('button', { name: 'Additional filters' })
        .click(within())
      await page
        .getByLabel('Profile UUID', { exact: true })
        .fill(exact.profileUuid, within())
      await page
        .getByLabel('Model', { exact: true })
        .fill(exact.model, within())
      await page
        .getByLabel('Assignment state', { exact: true })
        .selectOption('assigned', within())
      await page
        .getByLabel('ADE enrolment', { exact: true })
        .selectOption('awaiting', within())
      await apply()
      await expect(serial('PENDING')).toBeVisible(within())
      expect(requests.at(-1)).toEqual({
        view: 'filtered',
        assignment: 'assigned',
        enrolment: 'awaiting',
        model: exact.model,
        profile: `profile:${exact.profileUuid}`,
      })
      await expect(noProfile).toBeVisible(within())
      await expect(
        page.getByRole('checkbox', { name: 'Select PENDING' }),
      ).toHaveCount(0, within())
    }),
)

test(
  'browser: Automated restores filtered results and only assignable selection after a serial record',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url, budget) => {
      const within = () => ({ timeout: budget() })
      const [first, outside, selected, changed] = fixture.devices
      const model = selected.model
      const cursor = first.id
      const listPath = '/api/v1/mdm/ade-devices'
      const detailPath = `${listPath}/${selected.id}`
      let detailOpened = false
      await page.route('**/api/v1/**', (route) => {
        const { pathname, searchParams } = new URL(route.request().url())
        if (pathname === detailPath) {
          detailOpened = true
          const {
            devices: _devices,
            nextCursor: _nextCursor,
            ...snapshot
          } = fixture
          return route.fulfill({ json: { ...snapshot, device: selected } })
        }
        if (pathname === listPath) {
          const filtered = searchParams.get('model') === model
          const next = filtered && searchParams.get('cursor') === cursor
          const devices = next
            ? [
                selected,
                {
                  ...changed,
                  model,
                  assignmentState: detailOpened
                    ? 'no-longer-assigned'
                    : 'assigned',
                },
              ]
            : filtered
              ? [{ ...first, model }]
              : [outside]
          return route.fulfill({
            json: {
              ...fixture,
              devices,
              nextCursor: filtered && !next ? cursor : null,
              fleetNoProfileCount: 2,
            },
          })
        }
        return route.fulfill({ status: 404, json: {} })
      })
      await loadFixture(page, url, { budget })
      await fixtureLink(page).click(within())
      const serial = (device) =>
        page.getByRole('link', { name: device.serial, exact: true })
      const select = (device) =>
        page.getByRole('checkbox', {
          name: `Select ${device.serial}`,
          exact: true,
        })
      const filter = page.getByLabel('Model', { exact: true })
      await expect(serial(outside)).toBeVisible(within())
      await page
        .getByRole('button', { name: 'Additional filters' })
        .click(within())
      await filter.fill(model, within())
      await page.getByRole('button', { name: 'Apply filters' }).click(within())
      await page.getByRole('link', { name: 'Next ADE records' }).click(within())
      await select(selected).check(within())
      await select(changed).check(within())
      await expect(page.getByText('2 selected on this page')).toBeVisible(
        within(),
      )

      await serial(selected).click(within())
      await expect(
        page.getByRole('heading', { name: selected.serial, level: 1 }),
      ).toBeVisible(within())
      const returned = page.waitForRequest(
        (request) => new URL(request.url()).pathname === listPath,
        within(),
      )
      await page.getByRole('link', { name: 'All ADE devices' }).click(within())
      const query = new URL((await returned).url()).searchParams
      expect(Object.fromEntries(query)).toEqual({
        view: 'filtered',
        cursor,
        model,
      })
      await expect(filter).toHaveValue(model, within())
      await expect(serial(outside)).toHaveCount(0, within())
      await expect(
        page.getByRole('row').filter({ has: serial(changed) }),
      ).toContainText('No longer assigned', within())
      await expect(select(changed)).toHaveCount(0, within())
      await expect(select(selected)).toBeChecked(within())
      await expect(page.getByText('1 selected on this page')).toBeVisible(
        within(),
      )
    }),
)

test(
  'browser: Automated excludes retired profile choices and assigns only selected devices',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url, budget) => {
      const within = () => ({ timeout: budget() })
      const profilePage = JSON.parse(
        await readFile(
          new URL(
            '../../../../internal/mdm/adeprofile/testdata/console/page.json',
            import.meta.url,
          ),
          'utf8',
        ),
      )
      const change = JSON.parse(
        await readFile(
          new URL(
            '../../../../internal/mdm/adeprofile/testdata/console/change.json',
            import.meta.url,
          ),
          'utf8',
        ),
      )
      const posts = []
      let profileReads = 0
      const [active, departed, pending] = fixture.devices
      const availableProfile = { ...profilePage.profiles[0], isDefault: true }
      const retiredProfile = {
        ...profilePage.profiles[0],
        id: 'UFJPRklMRS1SRVRJUkVE',
        profileUuid: 'PROFILE-RETIRED',
        profileName: 'Retired Macs',
        retired: true,
      }
      const inventory = {
        ...fixture,
        devices: fixture.devices.map((device) =>
          device.id === pending.id
            ? {
                ...device,
                profileUuid: retiredProfile.profileUuid,
                profileName: retiredProfile.profileName,
              }
            : device,
        ),
      }
      await page.route('**/api/v1/mdm/**', (route) => {
        const request = route.request()
        const { pathname } = new URL(request.url())
        if (pathname.endsWith('/assignments')) {
          const body = request.postDataJSON()
          posts.push({ pathname, ...body })
          if (posts.length === 1) return route.abort('failed')
          const { devices: _devices, ...receipt } = change
          return route.fulfill({
            status: 202,
            json: {
              ...receipt,
              id: body.changeId,
              outcome: 'pending',
              started: false,
              assignedCount: null,
              readback: null,
              resolvedAt: null,
            },
          })
        }
        if (pathname.includes('/ade-profile-changes/')) {
          return route.fulfill({
            json: {
              ...change,
              id: pathname.split('/').at(-1),
              devices: change.devices.map((row, i) => ({
                ...row,
                id: [active, pending][i].id,
                serial: [active, pending][i].serial,
                observedProfileUuid:
                  i === 1
                    ? retiredProfile.profileUuid
                    : row.observedProfileUuid,
              })),
            },
          })
        }
        if (pathname.endsWith('/ade-profiles')) {
          profileReads += 1
          return profileReads === 1
            ? route.fulfill({ status: 503, json: {} })
            : route.fulfill({
                json: {
                  ...profilePage,
                  profiles: [retiredProfile, availableProfile],
                },
              })
        }
        if (pathname.endsWith('/ade-devices')) {
          const searched = new URL(request.url()).searchParams.get('serial')
          return route.fulfill({
            json: {
              ...inventory,
              fleetNoProfileCount: 2,
              devices: searched
                ? inventory.devices.filter(
                    (device) => device.serial === searched,
                  )
                : inventory.devices,
            },
          })
        }
        return route.fulfill({
          json: { configuredMinimumOS: '26.0', refusals: [] },
        })
      })
      await loadFixture(page, url, { budget })
      await fixtureLink(page).click(within())
      const select = (device) =>
        page.getByRole('checkbox', {
          name: `Select ${device.serial}`,
          exact: true,
        })
      await expect(select(active)).toBeVisible(within())
      await expect(select(departed)).toHaveCount(0, within())
      const observedProfile = page
        .getByRole('row')
        .filter({ has: select(pending) })
        .getByTitle(retiredProfile.profileUuid, { exact: true })
      await expect(observedProfile).toBeVisible(within())
      await expect(observedProfile).toHaveText(
        retiredProfile.profileName,
        within(),
      )
      await select(active).check(within())
      await page
        .getByRole('searchbox', { name: 'Search by serial number' })
        .fill(pending.serial, within())
      await page.getByRole('button', { name: 'Apply filters' }).click(within())
      await expect(select(active)).toHaveCount(0, within())
      await expect(select(pending)).not.toBeChecked(within())
      await expect(
        page.getByRole('button', { name: 'Assign profile', exact: true }),
      ).toBeDisabled(within())
      expect(posts).toEqual([])
      await page.getByRole('button', { name: 'Clear filters' }).click(within())
      await select(active).check(within())
      await select(pending).check(within())
      await page
        .getByRole('button', { name: 'Assign profile', exact: true })
        .click(within())
      const drawer = page.getByRole('dialog', { name: 'Assign an ADE profile' })
      await drawer.getByRole('button', { name: 'Try again' }).click(within())
      const picker = drawer.getByRole('combobox', { name: 'Enrolment profile' })
      const option = (profile) =>
        picker.getByRole('option', {
          name: `${profile.profileName} (${profile.profileUuid})`,
          exact: true,
        })
      await expect(option(availableProfile)).toHaveCount(1, within())
      expect(await option(retiredProfile).count()).toBe(0)
      const submit = drawer.getByRole('button', {
        name: 'Assign profile',
        exact: true,
      })
      await expect(submit).toBeDisabled(within())
      await picker.selectOption(availableProfile.id, within())
      await submit.click(within())
      await expect(drawer.getByText(/may have been recorded/)).toBeVisible(
        within(),
      )
      await submit.click(within())
      await expect(
        drawer.getByText('Partly done', { exact: true }),
      ).toBeVisible(within())
      const result = drawer.getByRole('table', { name: 'Selected devices' })
      const pendingResult = result
        .getByRole('row')
        .filter({ hasText: pending.serial })
      await expect(pendingResult).toContainText(
        'Not assigned: not in this Apple account',
        within(),
      )
      await expect(pendingResult).toContainText(
        retiredProfile.profileName,
        within(),
      )
      assertPosts(posts, availableProfile, [active.id, pending.id])
    }),
)

test(
  'browser: Automated distinguishes cooldown from failure and refreshes the last sync verdict',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url, budget) => {
      const within = () => ({ timeout: budget() })
      let status = 429
      let attempted = false
      await page.route('**/api/v1/mdm/ade-devices**', (route) =>
        route.fulfill({
          json: {
            ...fixture,
            sync: { ...fixture.sync, status: attempted ? 'stale' : 'current' },
            fleetNoProfileCount: 2,
          },
        }),
      )
      await page.route('**/api/v1/mdm/ade-device-sync', (route) => {
        attempted ||= status !== 429
        return route.fulfill({
          status,
          json: { error: status === 429 ? 'rate-limited' : 'unavailable' },
        })
      })
      await loadFixture(page, url, { budget })
      await fixtureLink(page).click(within())
      const sync = page.getByRole('button', {
        name: 'Sync ADE devices',
        exact: true,
      })
      await sync.click(within())
      await expect(
        page.getByRole('alert').filter({ hasText: 'requested recently' }),
      ).toBeVisible(within())
      await expect(page.getByText(/Local sync: current/)).toBeVisible(within())
      status = 503
      await sync.click(within())
      await expect(
        page.getByRole('alert').filter({ hasText: 'could not be confirmed' }),
      ).toBeVisible(within())
      await expect(page.getByText(/Local sync: stale/)).toBeVisible(within())
    }),
)

test(
  'browser: Automated uses its toolbar and opens the gated Apple Business lookup without leaving the list',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url, budget) => {
      const within = () => ({ timeout: budget() })
      const active = fixture.devices.find(
        (device) => device.serial === 'ACTIVE',
      )
      const requests = []
      const activity = []
      let connected = true
      let noToken = false
      await page.addInitScript(() => {
        Object.defineProperty(document, 'cookie', {
          get: () => '__Host-brewmdm-csrf=synthetic-browser-csrf',
        })
      })
      await page.route('**/api/v1/**', (route) => {
        const request = route.request()
        const { pathname, searchParams } = new URL(request.url())
        if (pathname.endsWith('/apple-business/device-activities')) {
          const body = request.postDataJSON()
          activity.push(body)
          if (body.action === 'status')
            return route.fulfill({ json: { connected } })
          if (body.serialNumber === 'AMBIGUOUS')
            return route.fulfill({ status: 409, json: {} })
          if (body.serialNumber === 'UNAVAILABLE')
            return route.fulfill({ status: 503, json: {} })
          if (body.action === 'lookup')
            return route.fulfill({
              json: {
                orgDeviceId: 'fixture-org-device',
                destinationServerId: 'fixture-service',
                canAssign: body.serialNumber === 'ACTIVE',
                canUnassign: false,
                canSchedule: false,
                canManage: false,
                deadline: null,
              },
            })
        }
        if (pathname.endsWith('/ade-devices')) {
          requests.push(Object.fromEntries(searchParams))
          const devices = noToken
            ? []
            : searchParams.has('serial')
              ? [active]
              : fixture.devices
          return route.fulfill({
            json: {
              ...fixture,
              status: noToken ? 'no-token' : 'observed',
              sync: noToken
                ? { status: 'unknown', startedAt: null, completedAt: null }
                : { ...fixture.sync, status: 'stale' },
              devices,
              // A continuation points to the final device in the response.
              nextCursor: searchParams.has('cursor')
                ? null
                : (devices.at(-1)?.id ?? null),
              fleetNoProfileCount: noToken ? null : 2,
            },
          })
        }
        if (pathname.endsWith('/ade/minimum-os-refusals'))
          return route.fulfill({
            json: { configuredMinimumOS: '26.0', refusals: [] },
          })
        return route.fulfill({ status: 404, json: {} })
      })

      const launch = async (reader = false) => {
        await loadFixture(page, `${url}${reader ? '?reader' : ''}`, { budget })
        await fixtureLink(page).click(within())
        await expect(
          page.getByRole('heading', { name: 'Automated', level: 1 }),
        ).toBeVisible(within())
      }
      await launch()
      const toolbar = page.locator('.console-list-page__toolbar')
      const lookup = page.getByRole('button', {
        name: 'Find Apple Business device',
        exact: true,
      })
      const dialog = page.getByRole('dialog', {
        name: 'Find Apple Business device',
      })
      const serial = page.getByRole('searchbox', {
        name: 'Search by serial number',
      })
      const sync = page.getByRole('button', {
        name: 'Sync ADE devices',
        exact: true,
      })
      const assign = page.getByRole('button', {
        name: 'Assign profile',
        exact: true,
      })
      await expect(page.getByText(/Local sync: stale/)).toBeVisible(within())
      await expect(
        toolbar.getByRole('searchbox', { name: 'Search by serial number' }),
      ).toBeVisible(within())
      await expect(
        toolbar.getByRole('button', { name: 'Sync ADE devices' }),
      ).toBeVisible(within())
      await expect(
        toolbar.getByRole('button', { name: 'Assign profile' }),
      ).toBeDisabled(within())
      await expect(
        toolbar.getByRole('button', {
          name: 'Find Apple Business device',
          exact: true,
        }),
      ).toBeVisible(within())
      await expect(
        toolbar.getByRole('link', { name: 'ADE token renewal runbook' }),
      ).toHaveAttribute('href', /\/ade-token-renewal/, within())
      await expect(
        toolbar.getByRole('link', { name: 'Automated enrolment profiles' }),
      ).toHaveAttribute(
        'href',
        '/devices/enrolment/automated/profiles',
        within(),
      )
      const about = page.getByRole('button', { name: 'About this page' })
      const hostRenewal = page.getByText(
        /Host import remains available for operators/i,
      )
      const tokenSetup = page.getByText(
        /Choose Manage ADE token to connect a service or renew its token/,
      )
      const countScope = page.getByText(
        'No profile count covers all local ADE records for this server.',
      )
      await expect(about).toBeVisible(within())
      await expect(hostRenewal).not.toBeVisible(within())
      await expect(tokenSetup).not.toBeVisible(within())
      await expect(countScope).not.toBeVisible(within())
      await about.click(within())
      await expect(hostRenewal).toBeVisible(within())
      await expect(tokenSetup).toBeVisible(within())
      await expect(countScope).toBeVisible(within())
      await expect(
        page.getByText(
          'Each record opens the pre-enrolment state of its device.',
        ),
      ).toBeVisible(within())
      await page.keyboard.press('Escape')
      await expect(hostRenewal).not.toBeVisible(within())
      await expect(about).toBeFocused(within())
      const back = page.getByRole('link', { name: 'Back to Add a device' })
      await expect(back).toHaveAttribute(
        'href',
        '/devices/enrolment?fixture=origin',
        within(),
      )
      await expect(dialog).toHaveCount(0, within())
      expect(activity).toEqual([{ action: 'status' }])

      await serial.fill('ACTIVE', within())
      await toolbar
        .getByRole('button', { name: 'Apply filters' })
        .click(within())
      await page.getByRole('link', { name: 'Next ADE records' }).click(within())
      await expect(
        page.getByRole('link', { name: 'First ADE records' }),
      ).toBeVisible(within())
      await page
        .getByRole('checkbox', { name: 'Select ACTIVE', exact: true })
        .check(within())
      const before = requests.length
      await page
        .getByRole('button', { name: 'View enrolment details for ACTIVE' })
        .click(within())
      const details = page.getByRole('dialog', {
        name: 'Enrolment details for ACTIVE',
      })
      await expect(details).toBeVisible(within())
      await details
        .getByRole('button', { name: 'Close Enrolment details for ACTIVE' })
        .click(within())
      await expect(details).toHaveCount(0, within())
      await expect(
        page.getByRole('checkbox', { name: 'Select ACTIVE', exact: true }),
      ).toBeChecked(within())
      await lookup.click(within())
      await expect(dialog).toBeVisible(within())
      const field = dialog.getByRole('textbox', {
        name: 'Apple Business serial number',
      })
      const find = async (value) => {
        await field.fill(value, within())
        await dialog
          .getByRole('button', { name: 'Find device', exact: true })
          .click(within())
      }
      await find('AMBIGUOUS')
      await expect(dialog.getByRole('alert')).toContainText(
        'could not be uniquely found',
        within(),
      )
      await find('UNAVAILABLE')
      await expect(dialog.getByRole('alert')).toContainText(
        'actions are unavailable',
        within(),
      )
      await find('NO-ACTION')
      await expect(
        dialog.getByText(/No Apple Business actions are available/),
      ).toBeVisible(within())
      await dialog
        .getByRole('button', { name: 'Clear selection' })
        .click(within())
      await expect(field).toBeEditable(within())
      await find(' ACTIVE ')
      const startAssignment = dialog.getByRole('button', {
        name: 'Assign to this service',
      })
      await startAssignment.click(within())
      const confirmation = page.getByRole('dialog', {
        name: 'Assign this device to this service?',
      })
      await expect(
        confirmation.getByText(/Destination service ID: fixture-service/),
      ).toBeVisible(within())
      const goBack = confirmation.getByRole('button', { name: 'Go back' })
      await goBack.click(within())
      await expect(confirmation).toHaveCount(0, within())
      await expect(startAssignment).toBeFocused(within())
      await expect(field).toHaveValue(' ACTIVE ', within())
      await startAssignment.click(within())
      await goBack.press('Escape', within())
      await expect(confirmation).toHaveCount(0, within())
      await expect(startAssignment).toBeFocused(within())
      expect(activity.slice(1)).toEqual(
        ['AMBIGUOUS', 'UNAVAILABLE', 'NO-ACTION', 'ACTIVE'].map(
          (serialNumber) => ({ action: 'lookup', serialNumber }),
        ),
      )
      await dialog
        .getByRole('button', { name: 'Close Find Apple Business device' })
        .click(within())
      await expect(dialog).toHaveCount(0, within())
      await expect(lookup).toBeFocused(within())
      await expect(serial).toHaveValue('ACTIVE', within())
      await expect(back).toHaveAttribute(
        'href',
        '/devices/enrolment?fixture=origin',
        within(),
      )
      await expect(
        page.getByRole('link', { name: 'First ADE records' }),
      ).toBeVisible(within())
      await expect(
        page.getByRole('checkbox', { name: 'Select ACTIVE', exact: true }),
      ).toBeChecked(within())
      await expect(assign).toBeEnabled(within())
      expect(requests).toHaveLength(before)
      expect(requests.at(-1)).toEqual({
        view: 'filtered',
        serial: 'ACTIVE',
        cursor: active.id,
      })

      const priorActivity = activity.length
      await launch(true)
      await expect(
        page.getByRole('link', { name: 'ACTIVE', exact: true }),
      ).toBeVisible(within())
      await expect(lookup).toHaveCount(0, within())
      await expect(sync).toHaveCount(0, within())
      await expect(assign).toHaveCount(0, within())
      expect(activity).toHaveLength(priorActivity)

      connected = false
      noToken = true
      const disconnected = page.waitForResponse(
        (response) =>
          response.url().endsWith('/apple-business/device-activities'),
        within(),
      )
      await launch()
      await disconnected
      await expect(
        page.getByText('No ADE token registered yet', { exact: true }),
      ).toBeVisible(within())
      await expect(
        page.getByRole('link', { name: 'ADE token setup instructions' }),
      ).toBeVisible(within())
      await expect(serial).toHaveCount(0, within())
      await expect(sync).toHaveCount(0, within())
      await expect(assign).toHaveCount(0, within())
      await expect(lookup).toHaveCount(0, within())
      expect(activity.slice(priorActivity)).toEqual([{ action: 'status' }])
    }),
)

function assertPosts(posts, profile, ids) {
  expect(posts).toHaveLength(2)
  expect(posts[0]).toEqual(posts[1])
  expect(posts[0].pathname).toBe(
    `/api/v1/mdm/ade-profiles/${profile.id}/assignments`,
  )
  expect(posts[0].deviceIds).toEqual(ids)
}

test(
  'browser: isolated ADE fixture reloads after a failed module request',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url, budget) => {
      // Drop the shared Phosphor bridge module, not a retired asset request.
      // Without a reload the entry link never renders.
      let dropping = true
      await page.route('**/src/components/icon.tsx', (route) =>
        dropping ? route.abort('failed') : route.continue(),
      )
      page.on('load', () => {
        dropping = false
      })
      const loads = await loadFixture(page, url, { budget })
      expect(loads).toBeGreaterThan(1)
      await expect(fixtureLink(page)).toBeVisible()
    }),
)
test(
  'browser: isolated ADE fixture names the module request that never loads',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url) => {
      await page.route('**/src/components/icon.tsx', (route) =>
        route.abort('failed'),
      )
      await expect(loadFixture(page, url, { timeout: 4000 })).rejects.toThrow(
        /did not render[\s\S]*Failed module requests: .*\/src\/components\/icon\.tsx net::ERR_FAILED/,
      )
    }),
)

test(
  'browser: Automated adds the selected devices to an open migration wave',
  { timeout: testTimeout },
  () =>
    withFixture(async (page, url, budget) => {
      const within = () => ({ timeout: budget() })
      const waveId = '11111111-1111-4111-8111-111111111111'
      const waves = '/api/v1/mdm/migration-waves'
      const at = '2026-12-01T09:00:00Z'
      const devices = fixture.devices.slice(0, 2).map((device) => ({
        ...device,
        assignmentState: 'assigned',
      }))
      const [chosen] = devices
      const sent = []
      await page.addInitScript(() => {
        Object.defineProperty(document, 'cookie', {
          get: () => '__Host-brewmdm-csrf=synthetic-browser-csrf',
        })
      })
      await page.route('**/api/v1/**', (route) => {
        const request = route.request()
        const { pathname } = new URL(request.url())
        if (pathname === '/api/v1/mdm/ade-devices')
          return route.fulfill({
            json: {
              ...fixture,
              devices,
              nextCursor: null,
              fleetNoProfileCount: 0,
            },
          })
        if (pathname === waves)
          return route.fulfill({
            json: {
              waves: [
                {
                  id: waveId,
                  name: 'Pilot',
                  note: null,
                  plannedDeadline: null,
                  revision: 1,
                  createdAt: at,
                  updatedAt: at,
                  closedAt: null,
                  deviceCount: 0,
                  counts: { waiting: 0, moved: 0, failed: 0 },
                },
              ],
              nextCursor: null,
            },
          })
        if (pathname === `${waves}/${waveId}/devices`) {
          sent.push([request.method(), request.postData()])
          return route.fulfill({
            json: {
              applied: true,
              revision: 2,
              added: [{ line: 1, serialNumber: chosen.serial }],
              alreadyInWave: [],
              inOtherWave: [],
              invalid: [],
            },
          })
        }
        return route.fulfill({ status: 404, json: {} })
      })
      await loadFixture(page, `${url}?planner`, { budget })
      await fixtureLink(page).click(within())
      const button = (name) => page.getByRole('button', { name, exact: true })
      await expect(button('Add to migration wave')).toBeDisabled(within())
      // Someone who only plans moves cannot assign profiles.
      await expect(button('Assign profile')).toHaveCount(0, within())
      await page
        .getByRole('checkbox', { name: `Select ${chosen.serial}`, exact: true })
        .check(within())
      await button('Add to migration wave').click(within())
      const dialog = page.getByRole('dialog', { name: 'Add to migration wave' })
      await dialog
        .getByRole('combobox', { name: 'Migration wave' })
        .selectOption('Pilot', within())
      await dialog
        .getByRole('button', { name: 'Add to wave', exact: true })
        .click(within())
      const added = page.getByRole('dialog', { name: 'Devices added' })
      await expect(added.getByText(/Added: 1/)).toBeVisible(within())
      await expect(
        added.getByRole('link', { name: 'Open the wave' }),
      ).toHaveAttribute(
        'href',
        `/devices/enrolment/migration/${waveId}`,
        within(),
      )
      expect(sent).toEqual([['POST', chosen.serial]])
    }),
)
