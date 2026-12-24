import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const groupsPath = '/api/v1/device-groups'
const actorId = '11111111-1111-4111-8111-111111111111'
const directoryGroupId = '22222222-2222-4222-8222-222222222222'
const removedGroupId = '33333333-3333-4333-8333-333333333333'
const savedAt = '2026-12-01T10:00:00Z'
const group = {
  id: '44444444-4444-4444-8444-444444444444',
  name: 'Lab Macs',
  description: null,
  ownership: null,
  kind: 'dynamic',
  currentRevision: 3,
  memberCount: 0,
  endpointCount: 0,
  createdAt: savedAt,
  updatedAt: savedAt,
}
const optionDefaults = {
  valueKind: 'choice',
  valuelessOperators: [],
  unit: '',
  source: '',
}
const options = [
  {
    ...optionDefaults,
    fact: 'assigned_directory_group',
    label: 'Assigned user’s directory group',
    category: 'Directory',
    operators: ['present'],
    choices: [{ value: directoryGroupId, label: 'Lab staff' }],
    parameter: null,
  },
  {
    ...optionDefaults,
    fact: 'posture_rule',
    label: 'Posture rule result',
    category: 'Compliance',
    operators: ['equals', 'not_equals'],
    choices: [{ value: 'non-compliant', label: 'Non-compliant' }],
    parameter: {
      label: 'Posture rule',
      operators: ['equals', 'not_equals'],
      choices: [{ value: 'storage-encryption', label: 'FileVault on' }],
    },
  },
]

test(
  'group editor shared controls preserve saved targets, rule choices and notes disclosure',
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
    const previews = []
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (
        request.method() === 'POST' &&
        url.pathname === `${groupsPath}/rule/preview`
      ) {
        previews.push(request.postDataJSON())
        return route.fulfill({
          json: {
            preview: {
              endpointIds: [],
              counts: { matching: 1, notMatching: 2, unknown: 0 },
            },
          },
        })
      }
      if (request.method() !== 'GET') return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session')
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
              'device-groups.read',
              'device-groups.manage',
            ],
            scope: 'general',
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })
      if (url.pathname === groupsPath)
        return route.fulfill({ json: { items: [group], nextCursor: null } })
      if (url.pathname === `${groupsPath}/rule/options`)
        return route.fulfill({ json: { options } })
      if (url.pathname === `${groupsPath}/${group.id}`)
        return route.fulfill({
          json: {
            result: {
              group,
              revision: {
                groupId: group.id,
                revision: group.currentRevision,
                name: group.name,
                description: group.description,
                membershipDigest: 'a'.repeat(43),
                endpointIds: [],
                mdmMembers: [],
                createdByUserId: actorId,
                createdAt: savedAt,
              },
              replayed: false,
            },
          },
        })
      if (url.pathname === `${groupsPath}/${group.id}/rule`)
        return route.fulfill({
          json: {
            rule: {
              predicate: {
                fact: 'assigned_directory_group',
                op: 'present',
                value: removedGroupId,
              },
            },
          },
        })
      return route.fulfill({ status: 404, json: { error: 'not-found' } })
    })

    await page.goto(`${origin}/devices`)
    await page
      .getByRole('navigation', { name: 'Devices navigation' })
      .getByRole('link', { name: 'Groups', exact: true })
      .click()
    await expect(page).toHaveURL(`${origin}/devices/groups`)
    await expect(
      page.getByRole('link', { name: group.name, exact: true }),
    ).toBeVisible()
    await page.getByRole('button', { name: 'New group', exact: true }).click()
    const drawer = page.getByRole('dialog', { name: 'New group' })
    const choice = (name) => drawer.getByRole('combobox', { name, exact: true })
    const missingChevrons = []
    async function recordChevrons(...names) {
      for (const name of names) {
        if (
          !(await choice(name)
            .locator('xpath=..')
            .locator('[data-slot="native-select-icon"]')
            .isVisible())
        )
          missingChevrons.push(name)
      }
    }
    const action = choice('Action')
    const fact = choice('Dynamic predicate')
    const op = choice('Operator')
    const directory = choice('SCIM directory group')
    const save = drawer.getByRole('button', { name: 'Save dynamic rule' })
    await expect(action.locator('option:checked')).toHaveText(
      'Create a new group',
    )
    await expect(fact).toBeDisabled()
    await action.selectOption({ label: `Revise ${group.name}` })
    await expect(action).toHaveValue(group.id)
    await expect(
      drawer.getByRole('textbox', { name: 'Group name' }),
    ).toHaveValue(group.name)
    await expect(directory).toHaveValue(removedGroupId)
    await expect(directory.locator('option:checked')).toHaveText(
      'Directory group no longer available',
    )
    await expect(directory.locator('option:checked')).toBeDisabled()
    await expect(save).toBeDisabled()
    await recordChevrons(
      'Action',
      'Rule kind',
      'Dynamic predicate',
      'Operator',
      'SCIM directory group',
    )

    await fact.selectOption({ label: 'Posture rule result' })
    const parameter = choice('Posture rule')
    const value = choice('Predicate value')
    await expect(parameter.locator('option:checked')).toHaveText(
      'Choose posture rule',
    )
    await expect(value.locator('option:checked')).toHaveText('Choose a value')
    await expect(op).toHaveValue('equals')
    await parameter.selectOption({ label: 'FileVault on' })
    await value.selectOption({ label: 'Non-compliant' })
    await op.selectOption({ label: 'is not' })
    await expect(parameter).toHaveValue('storage-encryption')
    await expect(value).toHaveValue('non-compliant')
    await recordChevrons('Posture rule', 'Predicate value')
    await choice('Rule kind').selectOption({ label: 'Negate' })
    await expect(
      drawer.getByRole('group', { name: 'Rule 1', exact: true }),
    ).toBeVisible()
    await drawer.getByRole('button', { name: 'Preview matches' }).click()
    await expect(drawer.getByText(/Preview: 1 device match/)).toBeVisible()
    assert.deepEqual(previews, [
      {
        not: {
          predicate: {
            fact: 'posture_rule',
            op: 'not_equals',
            package: 'storage-encryption',
            value: 'non-compliant',
          },
        },
      },
    ])

    await fact.selectOption({ label: 'Assigned user’s directory group' })
    await expect(op).toHaveValue('present')
    await expect(directory.locator('option:checked')).toHaveText(
      'Choose a directory group',
    )
    await expect(save).toBeDisabled()
    await directory.selectOption({ label: 'Lab staff' })
    await expect(directory).toHaveValue(directoryGroupId)
    await expect(save).toBeEnabled()
    await action.selectOption({ label: 'Create a new group' })
    await expect(
      drawer.getByRole('textbox', { name: 'Group name' }),
    ).toHaveValue('')
    await expect(choice('Rule kind')).toHaveValue('predicate')
    await expect(fact).toBeDisabled()
    await drawer.getByRole('button', { name: 'Close New group' }).click()

    const notes = page.getByRole('button', {
      name: 'Assignment coverage notes',
    })
    const note = page.getByText(
      'Your role cannot read Brewfile assignments, so they are not listed.',
    )
    await expect(notes.locator('button')).toHaveCount(0)
    await expect(note).toBeHidden()
    await notes.click()
    await expect(note).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(note).toBeHidden()
    assert.deepEqual(
      missingChevrons,
      [],
      'Missing shared chevrons in group editor',
    )
  },
)
