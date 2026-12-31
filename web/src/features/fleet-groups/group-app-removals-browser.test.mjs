import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const actorId = '11111111-1111-4111-8111-111111111111'
const phoneId = '22222222-2222-4222-8222-222222222222'
const macId = '33333333-3333-4333-8333-333333333333'
const savedAt = '2026-12-01T10:00:00Z'
const groupsPath = '/api/v1/device-groups'
const group = (id, name, kind) => ({
  id,
  name,
  kind,
  description: null,
  ownership: null,
  currentRevision: 1,
  memberCount: 2,
  endpointCount: 1,
  createdAt: savedAt,
  updatedAt: savedAt,
})
const staticGroup = group(
  '44444444-4444-4444-8444-444444444444',
  'Loan phones',
  'static',
)
const dynamicGroup = group(
  '55555555-5555-4555-8555-555555555555',
  'Lab devices',
  'dynamic',
)
const display = (deviceName) => ({
  deviceName,
  logicalName: null,
  modelName: 'iPhone',
  serialNumber: 'EXAMPLE1',
  platform: 'ios',
  modelFamily: 'iPhone',
})
const removals = {
  atLeast: false,
  apps: [
    {
      bundleIdentifier: 'com.example.editor',
      setInGit: false,
      deviceCount: 1,
      devices: [{ enrolmentId: phoneId, ...display('Loan phone 1') }],
    },
    {
      bundleIdentifier: 'com.example.notes',
      setInGit: true,
      deviceCount: 4,
      devices: [{ enrolmentId: phoneId, ...display('Loan phone 1') }],
    },
  ],
}
const platformRule = (value) => ({
  predicate: { fact: 'platform', op: 'equals', value },
})

test(
  'a group edit names the apps it takes off devices before it is saved',
  { timeout: 90_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const priorityWrites = []
    let priority = null
    let priorityRevision = 0
    let priorityAllowed = true
    const finishPriority = Promise.withResolvers()
    t.after(() => finishPriority.resolve())
    const asked = []
    const saved = []
    let answer = { json: removals }
    let gate = Promise.resolve()
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      const path = url.pathname
      if (url.origin !== origin) return route.abort()
      if (
        path === `/api/v1/mdm/device-groups/${staticGroup.id}/layer-priority`
      ) {
        if (request.method() === 'PUT') {
          priorityWrites.push(request.postDataJSON())
          if (priorityWrites.length === 1) {
            priority = 17
            priorityRevision = 1
            return route.fulfill({
              status: 409,
              json: {
                error: 'invalid-state',
                cause: 'stale-priority-revision',
              },
            })
          }
          await finishPriority.promise
          priority = request.postDataJSON().priority
          priorityRevision++
          return route.fulfill({
            json: { groupId: staticGroup.id, priority, priorityRevision },
          })
        }
        return route.fulfill({
          json: {
            groupId: staticGroup.id,
            priority,
            priorityRevision,
            setInGit: false,
          },
        })
      }
      if (request.method() === 'POST') {
        const body = request.postDataJSON()
        if (path.endsWith('/app-removals')) {
          asked.push({ path, body })
          await gate
          return route.fulfill(answer)
        }
        saved.push({ path, body })
        if (path.endsWith('/rule'))
          return route.fulfill({ json: { saved: true } })
        if (path === `${groupsPath}/${dynamicGroup.id}/rule/evaluate`)
          return route.fulfill({
            json: {
              changed: true,
              revision: {
                groupId: dynamicGroup.id,
                revision: 2,
                name: dynamicGroup.name,
                description: null,
                membershipDigest: 'a'.repeat(43),
                endpointIds: [macId],
                mdmMembers: [],
                createdByUserId: actorId,
                createdAt: savedAt,
              },
            },
          })
        return route.fulfill({
          status: 409,
          json: { error: 'stale-group-revision' },
        })
      }
      if (request.method() !== 'GET') return route.abort()
      if (!path.startsWith('/api/')) return route.continue()
      if (path === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: actorId,
            displayName: 'Fixture operator',
            role: 'operator',
            ownerAuthority: false,
            capabilities: [
              'fleet.read',
              'operations.read',
              ...(priorityAllowed ? ['operations.create'] : []),
              'device-groups.read',
              'device-groups.manage',
            ],
            scope: 'general',
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })
      if (path === groupsPath)
        return route.fulfill({
          json: { items: [staticGroup, dynamicGroup], nextCursor: null },
        })
      if (path === `${groupsPath}/rule/options`)
        return route.fulfill({
          json: {
            options: [
              {
                fact: 'platform',
                label: 'Platform',
                category: 'Device',
                operators: ['equals'],
                valueKind: 'choice',
                choices: [
                  { value: 'ios', label: 'iPhone' },
                  { value: 'macos', label: 'Mac' },
                ],
                valuelessOperators: [],
                parameter: null,
                unit: '',
                source: '',
              },
            ],
          },
        })
      if (path === `${groupsPath}/${dynamicGroup.id}/rule`)
        return route.fulfill({ json: { rule: platformRule('ios') } })
      const target = [staticGroup, dynamicGroup].find(
        ({ id }) => path === `${groupsPath}/${id}`,
      )
      if (target !== undefined)
        return route.fulfill({
          json: {
            result: {
              group: target,
              revision: {
                groupId: target.id,
                revision: 1,
                name: target.name,
                description: null,
                membershipDigest: 'a'.repeat(43),
                endpointIds: [macId],
                mdmMembers: [{ enrolmentId: phoneId, source: 'mdm' }],
                createdByUserId: actorId,
                createdAt: savedAt,
              },
              replayed: false,
              mdmDisplay: { [phoneId]: display('Loan phone 1') },
            },
          },
        })
      return route.fulfill({ status: 404, json: { error: 'not-found' } })
    })

    const review = page.getByRole('dialog', {
      name: 'This change removes apps',
    })
    const unchecked = page.getByRole('dialog', {
      name: 'App removals could not be checked',
    })
    const press = (dialog, name) =>
      dialog.getByRole('button', { name, exact: true }).click()
    const membersPath = `${groupsPath}/${staticGroup.id}`
    const members = { endpointIds: [macId], enrolmentIds: [] }
    const save = {
      path: `${membersPath}/revisions`,
      body: { name: staticGroup.name, ...members, expectedRevision: 1 },
    }
    const stale = page.getByText(/changed while you were editing/u)
    // Opens the group page afresh and removes the phone.
    async function removePhone() {
      asked.length = 0
      saved.length = 0
      await page.goto(`${origin}/devices/groups/${staticGroup.id}`)
      await page.getByRole('button', { name: 'Remove Loan phone 1' }).click()
    }

    await t.test(
      'a priority conflict reloads the revision before a deliberate retry',
      async () => {
        await page.goto(`${origin}/devices/groups/${staticGroup.id}`)
        await page
          .getByRole('button', { name: 'Edit profile layer priority' })
          .click()
        const input = page.getByLabel('Configuration priority', { exact: true })
        const savePriority = page.getByRole('button', { name: 'Save priority' })
        await expect(input).toBeVisible()
        await input.fill('25')
        await savePriority.click()
        await expect(page.getByText(/priority changed/u)).toBeVisible()
        await expect(input).toHaveValue('17')
        await input.fill('30')
        await savePriority.click()
        const drawer = page.getByRole('dialog', {
          name: 'Edit profile layer priority',
        })
        const close = drawer.getByRole('button', {
          name: 'Close Edit profile layer priority',
        })
        await expect(close).toBeDisabled()
        await page.keyboard.press('Escape')
        await expect(drawer).toBeVisible()
        finishPriority.resolve()
        await expect(drawer.getByText('Priority saved.')).toBeVisible()
        await expect(close).toBeEnabled()
        assert.deepEqual(priorityWrites, [
          { priority: 25, expectedPriorityRevision: 0 },
          { priority: 30, expectedPriorityRevision: 1 },
        ])
        priorityAllowed = false
        await page.reload()
        await page
          .getByRole('button', { name: 'Edit profile layer priority' })
          .click()
        await expect(
          page.getByText('Configuration priority', { exact: true }),
        ).toBeVisible()
        await expect(savePriority).toHaveCount(0)
      },
    )

    await t.test('the group page asks, and cancel saves nothing', async () => {
      await removePhone()
      await expect(review.getByRole('listitem')).toHaveText([
        'com.example.editor: 1 device: Loan phone 1',
        'com.example.notes (assignment set in Git): 4 devices: Loan phone 1 and 3 more',
      ])
      await expect(review).toContainText('5 app removals.')
      await press(review, 'Cancel')
      await expect(review).toHaveCount(0)
      await expect(
        page.getByRole('button', { name: 'Remove Loan phone 1' }),
      ).toBeEnabled()
      assert.deepEqual(asked, [
        { path: `${membersPath}/app-removals`, body: members },
      ])
      assert.deepEqual(saved, [])
    })

    await t.test('confirming saves the edit that was reviewed', async () => {
      await removePhone()
      await press(review, 'Save and remove apps')
      await expect(stale).toBeVisible()
      assert.deepEqual(saved, [save])
    })

    await t.test(
      'a profile alone requires confirmation and names the Macs affected',
      async () => {
        const profiles = [
          {
            identifier: 'com.example.login',
            name: 'Login window',
            deviceCount: 2,
          },
        ]
        answer = { json: { apps: [], profiles, atLeast: false } }
        await removePhone()
        const dialog = page.getByRole('dialog', {
          name: 'This change removes profiles',
        })
        await expect(dialog.getByRole('listitem')).toContainText(
          'Login window (com.example.login): 2 Macs',
        )
        assert.deepEqual(saved, [])
        await press(dialog, 'Cancel')
        assert.deepEqual(saved, [])

        answer = { json: { ...removals, profiles } }
        await removePhone()
        const both = page.getByRole('dialog', {
          name: 'This change removes apps and profiles',
        })
        await expect(both).toContainText('5 app removals')
        await expect(both).toContainText('2 profile removals')
        await press(both, 'Save and remove apps and profiles')
        await expect(stale).toBeVisible()
        assert.deepEqual(saved, [save])
      },
    )

    await t.test('an edit that removes nothing has no extra step', async () => {
      answer = { json: { apps: [], atLeast: false } }
      await removePhone()
      await expect(stale).toBeVisible()
      assert.equal(asked.length, 1)
      assert.deepEqual(saved, [save])
    })

    await t.test('a count that stopped says that it is a minimum', async () => {
      answer = { json: { ...removals, atLeast: true } }
      await removePhone()
      await expect(review).toContainText('At least 5 app removals.')
      await expect(review.getByRole('listitem').first()).toContainText(
        'at least 1 device',
      )
      await press(review, 'Cancel')
    })

    await t.test('a failed check leaves the choice to the person', async () => {
      answer = { status: 503, json: { error: 'service-unavailable' } }
      await removePhone()
      await press(unchecked, 'Cancel')
      await expect(unchecked).toHaveCount(0)
      assert.deepEqual(saved, [])
      await removePhone()
      await press(unchecked, 'Save anyway')
      await expect(stale).toBeVisible()
      assert.deepEqual(saved, [save])
    })

    await t.test('review precedes rule evaluation', async () => {
      answer = { json: removals }
      asked.length = 0
      saved.length = 0
      const pending = Promise.withResolvers()
      gate = pending.promise
      t.after(() => pending.resolve())
      await page.goto(`${origin}/devices/groups`)
      await page
        .getByRole('button', { name: `Revise group ${dynamicGroup.name}` })
        .click()
      const drawer = page.getByRole('dialog', { name: 'Revise group' })
      const choice = (name) =>
        drawer.getByRole('combobox', { name, exact: true })
      await expect(choice('Predicate value')).toHaveValue('ios')
      await choice('Predicate value').selectOption('macos')
      const saveRule = drawer.getByRole('button', {
        name: 'Save dynamic rule',
      })
      await saveRule.click()
      await expect(
        drawer.getByText(/Checking which apps the new rule removes/u),
      ).toBeVisible()
      pending.resolve()
      await expect(review).toContainText('when the group is next evaluated')
      await press(review, 'Cancel')
      await expect(review).toHaveCount(0)
      await expect(choice('Predicate value')).toHaveValue('macos')
      assert.deepEqual(asked, [
        {
          path: `${groupsPath}/${dynamicGroup.id}/app-removals`,
          body: { rule: platformRule('macos') },
        },
      ])
      assert.deepEqual(saved, [])
      await saveRule.click()
      await press(review, 'Save and remove apps')
      await expect(
        drawer.getByText('Published membership revision 2. Matched 1 device.'),
      ).toBeVisible()
      assert.deepEqual(saved, [
        {
          path: `${groupsPath}/${dynamicGroup.id}/rule`,
          body: platformRule('macos'),
        },
        { path: `${groupsPath}/${dynamicGroup.id}/rule/evaluate`, body: {} },
      ])
    })

    await t.test(
      'the group editor asks when a member is left out',
      async () => {
        asked.length = 0
        saved.length = 0
        await page.goto(`${origin}/devices/groups`)
        await page
          .getByRole('button', { name: `Revise group ${staticGroup.name}` })
          .click()
        const drawer = page.getByRole('dialog', { name: 'Revise group' })
        await drawer
          .getByRole('button', { name: 'Remove Loan phone 1' })
          .click()
        await drawer.getByRole('button', { name: 'Save new revision' }).click()
        await press(review, 'Cancel')
        await expect(review).toHaveCount(0)
        assert.deepEqual(asked, [
          { path: `${membersPath}/app-removals`, body: members },
        ])
        assert.deepEqual(saved, [])
      },
    )
  },
)
