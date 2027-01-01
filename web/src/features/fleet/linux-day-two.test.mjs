import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'
import roles from '../../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import ubuntuFacts from './ubuntu-device-facts.fixture.json' with { type: 'json' }

test(
  'a Linux fleet keeps retirement and membership without offering Apple actions',
  { timeout: 120000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const origin = 'http://127.0.0.1:' + server.httpServer.address().port
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const page = await browser.newPage({
      serviceWorkers: 'block',
      timezoneId: 'America/New_York',
    })
    await page.clock.install({ time: new Date('2026-11-30T12:01:00Z') })
    const session = {
      authenticated: true,
      userId: '33333333-3333-4333-8333-333333333333',
      displayName: 'Fixture owner',
      role: 'owner',
      ownerAuthority: true,
      scope: 'general',
      capabilities: roles.owner,
      idleExpiresAt: '2099-12-10T12:00:00Z',
      absoluteExpiresAt: '2099-12-10T12:00:00Z',
    }
    const list = consoleAnswer('/api/v1/devices', new URL(origin))
    const device = list.items[0]
    const devices = ['Ubuntu lab', 'Fedora lab'].map((name, i) => ({
      ...device,
      name,
      deviceName: name,
      id: i ? '55555555-5555-4555-8555-555555555555' : device.id,
      platform: 'linux',
      facts: null,
      mdmEnrolment: null,
      ddmFacts: null,
      runtimeSurfaceStatus: null,
    }))
    const group = '11111111-1111-4111-8111-111111111111'
    let mixed = false
    let externalRead = false
    const { ubuntuSecurityUpdates: assessment, ...baseFacts } = ubuntuFacts
    let facts = { ...baseFacts, hashRevision: 'brewmdm.device-facts/v3' }
    let platformFilter
    await page.route('**/*', (r) => {
      const url = new URL(r.request().url())
      if (url.origin !== origin) return r.abort()
      if (!url.pathname.startsWith('/api/')) return r.continue()
      if (url.pathname === '/api/v1/session')
        return r.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: session,
        })
      const path = url.pathname
      let json = consoleAnswer(path, url)
      if (path === '/api/v1/external-device-metadata/providers')
        externalRead = true
      const id = device.id
      const empty = { deviceId: id, items: [], nextCursor: null }
      const prefix = '/api/v1/devices/' + id
      if (path === prefix + '/facts')
        json = {
          deviceId: id,
          observationId: '22222222-2222-4222-8222-222222222222',
          collectedAt: facts.collectedAt,
          acceptedAt: '2026-11-30T12:00:01Z',
          facts,
        }
      if (path === prefix + '/custodians')
        json = {
          ...empty,
          directory: { holder: 'unassigned', current: null, history: [] },
        }
      if (path === prefix + '/notes/search') json = empty
      if (path === prefix + '/attachments')
        json = {
          deviceId: id,
          items: [],
          maximumAttachmentBytes: 10485760,
          maximumAttachmentsPerDevice: 50,
        }
      if (path === prefix + '/details')
        json = {
          deviceId: id,
          serialNumber: null,
          details: {
            custodian: null,
            assetTag: 'Lab asset',
            department: null,
            location: null,
            notes: null,
            purchaseDate: null,
            supplier: null,
            orderNumber: null,
            warrantyEnd: null,
            leaseEnd: null,
            price: null,
            tags: [],
          },
          updatedAt: null,
          updatedByUserId: null,
          appleBusiness: {
            state: 'unknown',
            orgDeviceId: null,
            productFamily: null,
            listedAt: null,
            activationLockLocked: null,
            activationLockType: null,
            migrationCapable: null,
            migrationStatus: null,
            migrationDeadline: null,
            detailObservedAt: null,
          },
        }
      if (path === prefix)
        json = {
          ...devices[0],
          livenessEvaluation: list.livenessEvaluation,
          linuxFormulaExecutor: false,
        }
      if (path === '/api/v1/devices') {
        platformFilter = url.searchParams.get('platform')
        json = { ...list, items: devices }
      }

      if (path === '/api/v1/device-groups') {
        json.items[0].memberCount = json.items[0].endpointCount = devices.length
      }
      if (path === '/api/v1/device-groups/' + group) {
        const { result } = json
        result.group.memberCount = result.group.endpointCount = devices.length
        result.revision.endpointIds = devices.map((d) => d.id)
        result.endpointMembers = devices.map(
          ({ id, name, platform, liveness }, i) => ({
            endpointId: id,
            name,
            platform: mixed && i === 1 ? 'macos' : platform,
            liveness,
          }),
        )
      }
      return json === undefined
        ? r.fulfill({ status: 503, json: {} })
        : r.fulfill({ json })
    })
    const main = page.getByRole('main')
    await page.goto(origin + '/devices?platform=linux')
    await page.getByRole('checkbox', { name: 'Select Ubuntu lab' }).check()
    await main
      .getByRole('region', { name: 'Bulk actions for checked devices' })
      .getByRole('button', { name: 'More actions', exact: true })
      .click()
    await expect(
      main.getByRole('button', { name: 'Retire', exact: true }),
    ).toBeVisible()
    await expect(main).not.toContainText('Run script now')
    await expect(page.getByLabel('Bulk MDM actions')).toHaveCount(0)
    await expect(main).not.toContainText('Moving from another MDM')
    await page.locator('summary').filter({ hasText: 'Filters' }).click()
    await expect(page.locator('#fleet-platform')).toHaveValue('linux')
    await expect(
      page.locator('#fleet-supervised,#fleet-enrolment-type,#fleet-ring'),
    ).toHaveCount(0)
    await expect(page.getByLabel('Agent release mismatch')).toHaveCount(0)
    expect(platformFilter).toBe('linux')
    await page.goto(origin + '/devices/' + device.id + '?tab=attributes')
    await expect(main).toContainText('Lab asset')
    await expect(main).toContainText('Operator notes')
    await expect(main).not.toContainText('Apple Business')
    await expect(main).not.toContainText('External metadata')
    expect(externalRead).toBe(false)

    await main
      .getByRole('navigation', { name: 'Device record tabs' })
      .getByRole('link', { name: 'Inventory', exact: true })
      .click()
    const updates = main.getByRole('region', {
      name: 'Ubuntu security updates',
      exact: true,
    })
    const refresh = async (next) => {
      facts = next
      const button = main.getByRole('button', { name: 'Refresh facts' })
      await button.click()
      await expect(button).toBeEnabled()
    }
    await expect(updates).toContainText('Not reported')
    await expect(updates).not.toContainText('No updates')

    await refresh(ubuntuFacts)
    await expect(updates.locator('time')).toHaveAttribute(
      'datetime',
      '2026-11-30T11:58:30Z',
    )
    await expect(updates.locator('time')).toHaveText('30 Nov 2026, 06:58')
    await expect(updates.locator('time')).toHaveAttribute(
      'title',
      '30 Nov 2026, 11:58:30 UTC',
    )
    await expect(main.getByText('ubuntu', { exact: true })).toBeVisible()
    await expect(main.getByText('24.04', { exact: true })).toBeVisible()
    await expect(main.getByText('x86_64', { exact: true })).toBeVisible()
    await expect(updates.locator('tbody td')).toHaveText([
      'tree',
      'amd64',
      '1:2.0-1',
      '1:2.0-1ubuntu1',
      'Eligible',
      'tree',
      'i386',
      '1:1.9~rc1',
      '1:2.0-1ubuntu1',
      'Held',
      'example-data',
      'all',
      '2.1',
      '2.1+1',
      'Blocked',
    ])
    await expect(updates).not.toContainText('Homebrew')
    await expect(updates.getByRole('button')).toHaveCount(0)

    // The enrolled device also has a formula named tree. Its versions belong
    // to the Software tab, independently of both Debian architectures.
    const tabs = main.getByRole('navigation', { name: 'Device record tabs' })
    await tabs.getByRole('link', { name: 'Software', exact: true }).click()
    const formulae = main.getByRole('table', { name: 'Homebrew inventory' })
    await expect(formulae).toContainText('homebrew/core/tree')
    await expect(formulae).toContainText('2.0.0')
    await expect(formulae).not.toContainText('1:2.0-1ubuntu1')
    await expect(updates).toHaveCount(0)
    await tabs.getByRole('link', { name: 'Inventory', exact: true }).click()
    await expect(updates).toContainText('1:2.0-1ubuntu1')
    await expect(updates).not.toContainText('2.0.0')
    await expect(updates).not.toContainText('homebrew/core/tree')

    // An open Inventory tab must retire both positive and empty results.
    await page.clock.fastForward('00:30:00')
    await expect(updates).toContainText('Stale')
    await expect(updates.locator('table')).toHaveCount(0)
    const emptyReport = {
      ...baseFacts,
      ubuntuSecurityUpdates: {
        ...assessment,
        indexExpiresAt: '2026-12-01T12:00:00Z',
        updates: [],
      },
    }
    await refresh(emptyReport)
    await expect(updates).toContainText('No updates')
    await refresh({
      ...baseFacts,
      ubuntuSecurityUpdates: { state: 'complete', updates: [] },
    })
    await expect(main).toContainText('Refresh is partial')
    await expect(updates).toContainText('Unavailable')
    await expect(updates).not.toContainText('No updates')
    await refresh(emptyReport)
    await expect(updates).toContainText('No updates')
    await page.clock.fastForward('03:00:00')
    await expect(updates).toContainText('Stale')
    await expect(updates).not.toContainText('No updates')
    await refresh({
      ...baseFacts,
      ubuntuSecurityUpdates: { state: 'unavailable' },
    })
    await expect(main).not.toContainText('Refresh is partial')
    await expect(updates).toContainText('Unavailable')
    await expect(updates).not.toContainText('No updates')
    await refresh({ ...baseFacts, ubuntuSecurityUpdates: { state: 'stale' } })
    await expect(updates).toContainText('Stale')
    await expect(updates.locator('time')).toHaveCount(0)
    await expect(updates).not.toContainText('No updates')

    await refresh({
      ...baseFacts,
      hashRevision: 'brewmdm.device-facts/v3',
      operatingSystem: {
        ...baseFacts.operatingSystem,
        distributionId: 'fedora',
        version: '45',
      },
    })
    await expect(main.getByText('fedora', { exact: true })).toBeVisible()
    await expect(updates).toHaveCount(0)

    await page.goto(origin + '/devices/groups')
    await page.getByRole('button', { name: 'About this page' }).click()
    await expect(
      page.getByText(
        'Group diagnostics and MDM assignments do not apply to Linux devices.',
      ),
    ).toBeVisible()
    await page.keyboard.press('Escape')
    await main
      .getByRole('link', { name: 'Canary endpoints', exact: true })
      .click()
    await expect(main.getByRole('link', { name: 'Ubuntu lab' })).toBeVisible()
    await expect(
      main.getByRole('cell', { name: 'Linux', exact: true }),
    ).toHaveCount(2)
    await expect(main).not.toContainText('Send companion message')
    await expect(main).not.toContainText('Change automatic agent rollout')
    await expect(main).not.toContainText('Lost Mode')
    await main.getByRole('button', { name: 'Agent rollout status' }).click()
    const status = page.getByRole('dialog', { name: 'Agent rollout status' })
    await expect(status).toContainText('unavailable for Linux devices')
    await expect(status).not.toContainText('Change automatic agent rollout')
    await page.keyboard.press('Escape')
    await expect(status).toHaveCount(0)
    await page.goto(origin + '/devices/groups/' + group + '/assigned')
    await expect(main).toContainText('Nothing is assigned to this group')
    await expect(main).not.toContainText('Revise assignments')
    await page.goto(origin + '/devices?groupId=' + group)
    await expect(main).toContainText('Ubuntu lab')
    await expect(page.getByLabel('Bulk MDM actions')).toHaveCount(0)
    await expect(page.locator('#fleet-ring')).toHaveCount(0)
    await page.goto(origin + '/devices/' + device.id + '?tab=configuration')
    await expect(main).toContainText('Effective revision')
    await expect(main).toContainText(
      'Linux agents do not receive managed tap trust',
    )
    await expect(main).not.toContainText('Homebrew on this device trusts')

    mixed = true
    await page.goto(origin + '/devices/groups/' + group)
    await expect(main).toContainText('Send companion message')
    await main.getByRole('button', { name: 'Configure agent rollout' }).click()
    await expect(
      page.getByRole('dialog', { name: 'Configure agent rollout' }),
    ).toContainText('Change automatic agent rollout')
  },
)
