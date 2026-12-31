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
    const createWrites = []
    const createdGroup = {
      ...group,
      id: '55555555-5555-4555-8555-555555555555',
      name: 'Library Macs',
      description: 'Shared devices',
      kind: 'static',
      currentRevision: 1,
    }
    const createdPath = `${groupsPath}/${createdGroup.id}`
    const createdRevision = {
      groupId: createdGroup.id,
      revision: 1,
      name: createdGroup.name,
      description: createdGroup.description,
      membershipDigest: 'a'.repeat(43),
      endpointIds: [],
      mdmMembers: [],
      createdByUserId: actorId,
      createdAt: savedAt,
    }
    let ruleAttempts = 0
    let evaluationAttempts = 0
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
      if (request.method() === 'POST') {
        const path = url.pathname
        const body = request.postDataJSON()
        if (path === groupsPath) {
          createWrites.push({ step: 'create', body })
          return route.fulfill({
            json: {
              result: {
                group: createdGroup,
                revision: createdRevision,
                replayed: false,
              },
            },
          })
        }
        if (path === `${createdPath}/app-removals`)
          return route.fulfill({ json: { apps: [], atLeast: false } })
        if (path === `${createdPath}/rule`) {
          createWrites.push({ step: 'save rule', body })
          if (++ruleAttempts > 1)
            return route.fulfill({ json: { saved: true } })
        } else if (path === `${createdPath}/rule/evaluate`) {
          createWrites.push({ step: 'evaluate', body })
          if (++evaluationAttempts > 1)
            return route.fulfill({
              json: {
                revision: {
                  ...createdRevision,
                  revision: 2,
                  endpointIds: ['66666666-6666-4666-8666-666666666666'],
                },
                changed: true,
              },
            })
        } else return route.abort()
        return route.fulfill({
          status: 503,
          json: { error: 'service-unavailable' },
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
        return route.fulfill({
          json: {
            items: evaluationAttempts > 1 ? [group, createdGroup] : [group],
            nextCursor: null,
          },
        })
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
    let drawer = page.getByRole('dialog', { name: 'New group' })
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
    await expect(choice('Group kind')).toHaveValue('static')
    await expect(choice('Dynamic predicate')).toBeHidden()
    await drawer.getByRole('button', { name: 'Close New group' }).click()
    await page
      .getByRole('button', { name: `Revise group ${group.name}` })
      .click()
    drawer = page.getByRole('dialog', { name: 'Revise group' })
    const fact = choice('Dynamic predicate')
    const op = choice('Operator')
    let directory = choice('SCIM directory group')
    const save = drawer.getByRole('button', { name: 'Save dynamic rule' })
    await expect(
      drawer.getByRole('textbox', { name: 'Group name' }),
    ).toHaveValue(group.name)
    const currentName = drawer.getByRole('textbox', { name: 'Group name' })
    const reload = drawer.getByRole('button', { name: 'Reload revision' })
    await currentName.fill('Pending revision')
    await reload.click()
    const keep = page.getByRole('button', { name: 'Keep draft' })
    await expect(keep).toBeVisible({ timeout: 3000 })
    await keep.click({ timeout: 3000 })
    await expect(currentName).toHaveValue('Pending revision')
    await reload.click()
    await page
      .getByRole('button', { name: 'Discard draft and switch' })
      .click({ timeout: 3000 })
    await expect(currentName).toHaveValue(group.name)
    await expect(directory).toHaveValue(removedGroupId)
    await expect(directory.locator('option:checked')).toHaveText(
      'Directory group no longer available',
    )
    await expect(directory.locator('option:checked')).toBeDisabled()
    await expect(save).toBeDisabled()
    await recordChevrons(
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
    await drawer.getByRole('button', { name: 'Close Revise group' }).click()
    await page.getByRole('button', { name: 'New group', exact: true }).click()
    await page.getByRole('button', { name: 'Discard draft and switch' }).click()
    drawer = page.getByRole('dialog', { name: 'New group' })
    directory = choice('SCIM directory group')
    await expect(
      drawer.getByRole('textbox', { name: 'Group name' }),
    ).toHaveValue('')
    await expect(choice('Dynamic predicate')).toBeHidden()

    const groupName = drawer.getByRole('textbox', { name: 'Group name' })
    const description = drawer.getByRole('textbox', { name: 'Description' })
    const submit = drawer.getByRole('button', {
      name: 'Create group',
      exact: true,
    })
    await groupName.fill(createdGroup.name)
    await description.fill(createdGroup.description)
    await choice('Group kind').selectOption({ label: 'Rule-based' })
    await expect(choice('Rule kind')).toHaveValue('predicate')
    await expect(submit).toBeDisabled()
    await choice('Dynamic predicate').selectOption({
      label: 'Assigned user’s directory group',
    })
    await directory.selectOption({ label: 'Lab staff' })
    const rule = {
      predicate: {
        fact: 'assigned_directory_group',
        op: 'present',
        value: directoryGroupId,
      },
    }
    await drawer.getByRole('button', { name: 'Preview matches' }).click()
    await expect(drawer.getByText(/Preview: 1 device match/)).toBeVisible()
    assert.deepEqual(previews.at(-1), rule)
    assert.deepEqual(createWrites, [])

    await submit.click()
    await expect(
      drawer.getByText(/Group created, but the rule could not be saved/),
    ).toBeVisible()
    await expect(groupName).toHaveValue(createdGroup.name)
    await expect(description).toHaveValue(createdGroup.description)
    await expect(directory).toHaveValue(directoryGroupId)
    const create = {
      step: 'create',
      body: {
        name: createdGroup.name,
        description: createdGroup.description,
        endpointIds: [],
      },
    }
    const saveRule = { step: 'save rule', body: rule }
    const evaluate = { step: 'evaluate', body: {} }
    assert.deepEqual(createWrites, [create, saveRule])

    await drawer.getByRole('button', { name: 'Close New group' }).click()
    await page.getByRole('button', { name: 'New group', exact: true }).click()
    await expect(groupName).toHaveValue(createdGroup.name)
    await expect(description).toHaveValue(createdGroup.description)
    await expect(directory).toHaveValue(directoryGroupId)
    const retry = drawer.getByRole('button', { name: 'Try again', exact: true })
    await retry.click()
    await expect(
      drawer.getByText(/Rule saved, but membership could not be evaluated/),
    ).toBeVisible()
    await expect(directory).toHaveValue(directoryGroupId)
    assert.deepEqual(createWrites, [create, saveRule, saveRule, evaluate])

    await retry.click()
    await expect(
      page.getByText(/Published membership revision 2\. Matched 1 device\./),
    ).toBeVisible()
    assert.deepEqual(createWrites, [
      create,
      saveRule,
      saveRule,
      evaluate,
      evaluate,
    ])
    await expect(drawer).toHaveCount(0)
    await expect(
      page.getByRole('link', { name: createdGroup.name, exact: true }),
    ).toHaveAttribute('href', `/devices/groups/${createdGroup.id}`)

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
