import { localOrigin } from './fixtures/local-origin'
import { Buffer } from 'node:buffer'
import library from '../src/features/mdm-configuration/library.fixture.json' with { type: 'json' }
import cohortChoices from '../src/features/mdm-cohorts/choices.fixture.json' with { type: 'json' }
import cohortPreview from '../src/features/mdm-cohorts/preview.fixture.json' with { type: 'json' }
import cohortPage from '../src/features/mdm-cohorts/page.fixture.json' with { type: 'json' }
import type { Page } from '@playwright/test'
import { expect, test } from './fixtures/console-test'
import roleCapabilities from './fixtures/role-capabilities.json' with { type: 'json' }
import { consoleAnswer } from '../test/fixtures/console-walk-api.mjs'

async function fixture(page: Page) {
  await page.route('**/api/v1/**', (route) => {
    const request = route.request()
    if (request.method() !== 'GET') return route.fulfill({ status: 503 })
    const url = new URL(request.url())
    if (url.pathname === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
        },
        json: {
          authenticated: true,
          userId: '33333333-3333-4333-8333-333333333333',
          displayName: 'Owner',
          role: 'owner',
          ownerAuthority: true,
          capabilities: roleCapabilities.owner,
          scope: 'general',
          idleExpiresAt: '2099-12-10T12:00:00Z',
          absoluteExpiresAt: '2099-12-10T13:00:00Z',
        },
      })
    const answer = consoleAnswer(url.pathname, url)
    return answer === undefined
      ? route.fulfill({ status: 503 })
      : route.fulfill({ json: answer })
  })
}

const editors = [
  {
    path: '/settings/notifications',
    search: 'Notifications',
    button: 'Create subscription',
    field: '#notification-url',
    value: 'https://example.test/notify',
  },
  {
    path: '/settings/service-certificates',
    search: 'Service certificates',
    button: 'Configure certificate',
    field: '#service-certificate-slug',
    value: 'example-ca',
  },
  {
    path: '/settings/enrolment-identity-issuer',
    search: 'Enrolment identity issuer',
    button: 'Configure external CA',
    field: '#enrolment-issuer-name',
    value: 'Example CA',
  },
  {
    path: '/settings/remediation',
    search: 'Automatic remediation',
    button: 'Edit rate limit',
    field: 'input[type=number]',
    value: '45',
  },
]
for (const editor of editors) {
  test('protect the draft in ' + editor.button, async ({ page }) => {
    await fixture(page)
    const results = '/settings/all?' + new URLSearchParams({ q: editor.search })
    await page.goto(results)
    const enter = async () => {
      await page
        .locator('#console-content a[href="' + editor.path + '"]')
        .first()
        .click()
      await expect(page).toHaveURL(editor.path)
    }
    await enter()
    const open = page
      .getByRole('button', { name: editor.button, exact: true })
      .first()
    const form = page.getByRole('dialog').first()
    const field = form.locator(editor.field).first()
    const question = page.getByRole('dialog', {
      name: 'Discard unsaved changes?',
    })
    for (const action of ['Escape', 'outside', 'close', 'Back']) {
      const leave = async () => {
        if (action === 'Escape') await page.keyboard.press('Escape')
        else if (action === 'outside')
          await page
            .locator('.ui-dialog-backdrop')
            .first()
            .click({ position: { x: 40, y: 280 } })
        else if (action === 'close')
          await form
            .getByRole('button', { name: /^Close /u })
            .first()
            .click()
        else await page.evaluate(() => history.back())
      }
      await open.click()
      await expect(field).toBeVisible()
      const initial = await field.inputValue()
      await leave()
      await expect(form).toHaveCount(0)
      if (action === 'Back') {
        await expect(page).toHaveURL(results)
        await enter()
      }
      await open.click()
      await expect(field).toHaveValue(initial)
      await field.fill(editor.value)
      await leave()
      await expect(question).toBeVisible()
      await question.getByRole('button', { name: 'Keep editing' }).click()
      await expect(question).toHaveCount(0)
      await expect(field).toHaveValue(editor.value)
      await leave()
      await question
        .getByRole('button', {
          name: action === 'Back' ? 'Discard and leave' : 'Discard',
          exact: true,
        })
        .click()
      await expect(form).toHaveCount(0)
      if (action === 'Back') await expect(page).toHaveURL(results)
    }
  })
}

test('a discarded webhook key is empty on reopening and reverted fields close cleanly', async ({
  page,
}) => {
  await fixture(page)
  await page.goto('/settings/notifications')
  const open = page.getByRole('button', { name: 'Create subscription' }).first()
  await open.click()
  const secret = page.locator('#notification-signing-key')
  await secret.fill(crypto.randomUUID())
  await page.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(
    page.getByRole('dialog', { name: 'Discard unsaved changes?' }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Discard', exact: true }).click()
  await open.click()
  await expect(secret).toBeEmpty()
  await secret.fill(crypto.randomUUID())
  await secret.fill('')
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

for (const [path, button] of [
  ['/settings/secrets', 'Set secret'],
  ['/compliance/macos-baseline', 'Set tenant bindings'],
  ['/settings/enrolment-identity-issuer', 'Configure external CA'],
]) {
  test('discard clears the secret for ' + button, async ({ page }) => {
    await fixture(page)
    await page.goto(path)
    const open = page.getByRole('button', { name: button, exact: true }).first()
    await open.click()
    const password = page
      .getByRole('dialog')
      .locator('input[type=password]')
      .first()
    await password.fill(crypto.randomUUID())
    await page.keyboard.press('Escape')
    const question = page.getByRole('dialog', {
      name: 'Discard unsaved changes?',
    })
    await expect(question).toBeVisible()
    await question.getByRole('button', { name: 'Discard', exact: true }).click()
    await open.click()
    await expect(password).toBeEmpty()
  })
}

test('a saved ring limit closes without a discard prompt', async ({ page }) => {
  await fixture(page)
  const items: unknown[] = []
  await page.route('**/api/v1/remediation', (route) => {
    const url = new URL(route.request().url())
    return route.fulfill({
      json: { ...(consoleAnswer(url.pathname, url) as object), items },
    })
  })
  await page.route('**/api/v1/remediation/rings/canary', (route) => {
    const { enabled, waveLimit, rateWindowSeconds } = route
      .request()
      .postDataJSON()
    items.push({
      ring: 'canary',
      enabled,
      waveLimit,
      rateWindowSeconds,
      changedAt: '2026-12-01T10:00:00Z',
      revision: 1,
    })
    return route.fulfill({ status: 204 })
  })
  await page.goto('/settings/remediation')
  await page.getByRole('button', { name: 'Edit rate limit' }).first().click()
  const dialog = page.getByRole('dialog', { name: 'Edit canary rate limit' })
  await dialog.getByLabel('Maximum upgrades per window').fill('7')
  await dialog.getByRole('button', { name: 'Save canary rate limit' }).click()
  await expect(dialog).toContainText('Up to 7 upgrades')
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

for (const [path, button, field] of [
  ['/software/requests', 'New software request', 'Package identity'],
  ['/library/commands', 'Save a vetted command', 'Name'],
]) {
  test('discard really clears the ' + button + ' draft', async ({ page }) => {
    await fixture(page)
    await page.goto(path)
    const open = page.getByRole('button', { name: button, exact: true })
    await open.click()
    const input = page
      .getByRole('dialog', { name: button })
      .getByLabel(field, { exact: true })
    await input.fill('example')
    await page.keyboard.press('Escape')
    await page
      .getByRole('dialog', { name: 'Discard unsaved changes?' })
      .getByRole('button', { name: 'Discard', exact: true })
      .click()
    await open.click()
    await expect(input).toBeEmpty()
  })
}

test('a submitted software request closes without a discard prompt', async ({
  page,
}) => {
  await fixture(page)
  await page.route('**/api/v1/catalogue/requests', (route) => {
    const request = route.request()
    if (request.method() !== 'POST') return route.fallback()
    return route.fulfill({
      status: 201,
      json: {
        ...request.postDataJSON(),
        requestId: crypto.randomUUID(),
        globalPopularity: null,
        creator: { kind: 'console-user', userId: crypto.randomUUID() },
        state: 'pending',
        createdAt: 1,
        stateChangedAt: 1,
        stateChangedByUserId: null,
        rejectionReason: null,
        proposedPolicyRevisionId: null,
        activatedPolicyRevision: null,
      },
    })
  })
  await page.goto('/software/requests')
  await page.getByRole('button', { name: 'New software request' }).click()
  const dialog = page.getByRole('dialog', { name: 'New software request' })
  await dialog.getByLabel('Package identity').fill('homebrew/core/tree')
  await dialog.getByLabel('Reason').fill('Inspect builds')
  await dialog.getByRole('button', { name: 'Submit request' }).click()
  await expect(dialog).toContainText('Request submitted.')
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('adding a second report keeps the first selection and protects the schedule', async ({
  page,
}) => {
  await fixture(page)
  await page.route('**/api/v1/reports', (route) => {
    const url = new URL(route.request().url())
    return route.fulfill({
      json: {
        ...(consoleAnswer(url.pathname, url) as object),
        types: ['software-inventory', 'operation-outcomes'],
      },
    })
  })
  await page.route('**/api/v1/report-schedules*', (route) =>
    route.fulfill({ json: { available: true, items: [], nextCursor: null } }),
  )
  await page.route('**/api/v1/report-recipients*', (route) =>
    route.fulfill({ json: { items: [], nextCursor: null } }),
  )
  await page.goto('/settings/all?q=weekly+digest')
  await page
    .getByRole('link', { name: 'Report schedules', exact: true })
    .click()
  await expect(page).toHaveURL('/activity/reports?view=schedules')
  await expect(
    page.getByRole('button', { name: 'New digest schedule' }),
  ).toBeVisible()
  await page.goBack()
  await expect(
    page.getByRole('searchbox', { name: 'Find a setting' }),
  ).toHaveValue('weekly digest')

  await page.goto('/activity/reports')
  await page
    .getByRole('link', { name: 'Scheduled digests', exact: true })
    .click()
  await page.getByRole('button', { name: 'New digest schedule' }).click()
  const types = page.locator('#report-schedule-types')
  await expect(types).toHaveValues(['software-inventory'])
  await types.selectOption(['software-inventory', 'operation-outcomes'])
  await page.keyboard.press('Escape')
  const question = page.getByRole('dialog', {
    name: 'Discard unsaved changes?',
  })
  await expect(question).toBeVisible()
  await question.getByRole('button', { name: 'Keep editing' }).click()
  await expect(types).toHaveValues(['software-inventory', 'operation-outcomes'])
  await types.selectOption('software-inventory')
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('closing a definition keeps its page-owned draft without offering to discard it', async ({
  page,
}) => {
  await fixture(page)
  await page.goto('/devices/attributes')
  const open = page.getByRole('button', { name: 'Create definition' })
  await open.click()
  const name = page.locator('#custom-attribute-name')
  await name.fill('Example')
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await open.click()
  await expect(name).toHaveValue('Example')
})

test('discarding an assignment edit restores the role in the proposal', async ({
  page,
}) => {
  await fixture(page)
  await page.goto('/devices/groups/assignments')
  await page.getByRole('button', { name: 'Add workload' }).click()
  await page.locator('#cohort-existing-assignment').selectOption({ index: 1 })
  await page.getByRole('button', { name: 'Add to proposal' }).click()
  const edit = page.getByRole('button', { name: /^Edit /u }).first()
  await edit.click()
  const role = page.getByLabel('Enrolment profile role', { exact: true })
  await expect(role).toHaveValue('server')
  await role.selectOption('laptop')
  await page.keyboard.press('Escape')
  await page
    .getByRole('dialog', { name: 'Discard unsaved changes?' })
    .getByRole('button', { name: 'Discard', exact: true })
    .click()
  await edit.click()
  await expect(role).toHaveValue('server')
  await role.selectOption('laptop')
  await page.getByRole('button', { name: 'Done', exact: true }).click()
  await edit.click()
  await expect(role).toHaveValue('laptop')
})

test('reviews group assignment targets after editing a workload', async ({
  page,
}) => {
  await fixture(page)
  const ids = new Map([
    ['server', cohortPreview.id],
    ['laptop', '22222222-2222-4222-8222-222222222222'],
  ])
  const previews = '**/api/v1/mdm/cohorts/previews'
  await page.route(previews, (route) => {
    const request = route.request()
    if (request.method() !== 'POST') return route.fallback()
    const id = ids.get(request.postDataJSON().workloads[0]?.roles[0])
    if (!id) return route.fulfill({ status: 422 })
    return route.fulfill({
      json: {
        ...cohortPreview,
        id,
        counts: {
          ...cohortPreview.counts,
          included: 0,
          unknown: 1,
          add: 0,
          unchanged: 1,
        },
        publishable: false,
      },
    })
  })
  for (const id of ids.values()) {
    await page.route(`${previews}/${id}`, (route) =>
      route.fulfill({
        json: {
          ...cohortPage,
          items: [
            {
              ...cohortPage.items[0],
              class: 'unknown',
              delta: 'unchanged',
              desiredRevision: '',
              reasons: [],
            },
          ],
        },
      }),
    )
  }

  await page.goto('/devices/groups')
  await page.getByRole('link', { name: 'Assign items to groups' }).click()
  await expect(page).toHaveURL('/devices/groups/assignments')
  await page.getByRole('button', { name: 'Add workload' }).click()
  await page.locator('#cohort-existing-assignment').selectOption({ index: 1 })
  await page.getByRole('button', { name: 'Add to proposal' }).click()

  const preview = page.getByRole('button', { name: 'Preview targets' })
  const reason = page.getByLabel('Audited override reason')
  const publish = page.getByRole('button', {
    name: 'Publish desired revisions',
  })
  await preview.click()
  await expect(reason).toBeVisible()
  await expect(preview).toBeEnabled()
  await expect(publish).toBeDisabled()
  await reason.fill('Proceed with the server assignment')
  await expect(publish).toBeEnabled()

  await page
    .getByRole('button', { name: /^Edit /u })
    .first()
    .click()
  await page
    .getByLabel('Enrolment profile role', { exact: true })
    .selectOption('laptop')
  await page.getByRole('button', { name: 'Done', exact: true }).click()
  await expect(
    page
      .getByRole('table', { name: 'Proposed assignments' })
      .getByRole('cell', { name: 'Laptop', exact: true }),
  ).toBeVisible()
  await expect(reason).toHaveCount(0)
  await preview.click()
  await expect(reason).toBeVisible()
  await expect(preview).toBeEnabled()
  await expect.soft(reason, 'Review reason starts blank').toHaveValue('')
  await expect.soft(publish, 'Review requires a reason').toBeDisabled()
  await reason.fill('Proceed with the laptop assignment')
  await expect(publish).toBeEnabled()
})

async function discardDraft(page: Page) {
  await page.keyboard.press('Escape')
  const prompt = page.getByRole('dialog', { name: 'Discard unsaved changes?' })
  await expect(prompt).toBeVisible()
  await prompt.getByRole('button', { name: 'Discard', exact: true }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
}

for (const [path, button, field] of [
  ['/activity/commands', 'New Homebrew command', 'Group revision'],
  ['/compliance/maintenance-windows', 'Create quiet hours', 'Name'],
  ['/software/policy-terms', 'Edit version ceilings', 'Fleet version ceilings'],
  [
    '/devices/groups/11111111-1111-4111-8111-111111111111',
    'Send companion message',
    'Title',
  ],
]) {
  test('discard resets ' + button, async ({ page }) => {
    await fixture(page)
    await page.goto(path)
    const open = page.getByRole('button', { name: button, exact: true })
    await open.click()
    const input = page.getByRole('dialog').getByLabel(field, { exact: true })
    const initial = await input.inputValue()
    await input.fill('42')
    await discardDraft(page)
    await open.click()
    await expect(input).toHaveValue(initial)
  })
}

test('discard resets the export model', async ({ page }) => {
  await fixture(page)
  await page.goto('/activity/exports')
  const open = page.getByRole('button', { name: 'Create export', exact: true })
  await open.click()
  const model = page.locator('#export-model')
  await model.selectOption('installed-packages')
  await discardDraft(page)
  await open.click()
  await expect(model).toHaveValue('devices')
})

test('discard resets a device attribute target', async ({ page }) => {
  await fixture(page)
  await page.route('**/api/v1/custom-attributes', (route) =>
    route.fulfill({
      json: {
        definitions: {
          revision: 1,
          issuedAt: '2026-01-01T00:00:00Z',
          definitions: [
            {
              definitionId: 'rack',
              name: 'Rack',
              valueType: 'string',
              adminSet: true,
            },
          ],
        },
        values: [],
      },
    }),
  )
  await page.goto('/devices/attributes')
  const open = page.getByRole('button', { name: 'Set or clear value' })
  await open.click()
  const target = page.locator('#admin-attribute-device')
  await target.fill('example')
  await discardDraft(page)
  await open.click()
  await expect(target).toBeEmpty()
})

test('discard resets selected script targets', async ({ page }) => {
  await fixture(page)
  await page.goto('/library/scripts/11111111-1111-4111-8111-111111111111')
  const open = page.getByRole('button', { name: 'Run now', exact: true })
  await open.click()
  const target = page.getByRole('dialog').getByRole('checkbox').first()
  await target.check()
  await discardDraft(page)
  await open.click()
  await expect(target).not.toBeChecked()
})

for (const action of ['remove', 'filter'])
  test('assignment protects a group edit after ' + action, async ({ page }) => {
    await fixture(page)
    const id = '33333333-3333-4333-8333-333333333333'
    await page.route('**/api/v1/mdm/cohorts/sources', (route) => {
      return route.fulfill({
        json: {
          ...cohortChoices,
          groups: [{ id, name: 'Studio', memberCount: 1 }],
          workloads: [{ ...cohortChoices.workloads[0], includeGroups: [id] }],
        },
      })
    })
    await page.goto('/devices/groups/assignments')
    await page.getByRole('button', { name: 'Add workload' }).click()
    await page.locator('#cohort-existing-assignment').selectOption({ index: 1 })
    await page.getByRole('button', { name: 'Add to proposal' }).click()
    const edit = page.getByRole('button', { name: /^Edit /u }).first()
    await edit.click()
    const remove = page.getByRole('button', { name: /Remove Studio/u })
    if (action === 'remove') await remove.click()
    else {
      const selected = page
        .getByRole('checkbox', { name: /Select Studio/u })
        .first()
      await selected.uncheck()
      await page
        .getByRole('dialog')
        .getByRole('searchbox')
        .first()
        .fill('not here')
      const role = page.getByLabel('Enrolment profile role', { exact: true })
      await role.selectOption('laptop')
      await role.selectOption('server')
    }
    await discardDraft(page)
    await edit.click()
    await expect(remove).toBeVisible()
  })

test('discard resets a replacement profile and its reinstall choice', async ({
  page,
}) => {
  await fixture(page)
  const item = { ...library.items[0], libraryRevision: 1 }
  await page.route('**/api/v1/mdm/builder/library*', (route) =>
    route.fulfill({ json: { ...library, items: [item] } }),
  )
  await page.goto('/library/configuration/profile/' + item.id)
  const open = page.getByRole('button', { name: 'Replace', exact: true })
  await open.click()
  const form = page.getByRole('dialog', { name: 'Replace profile' })
  const choice = form.getByRole('radio').first()
  await choice.check()
  await form.getByLabel('Profile file').setInputFiles({
    name: 'example.mobileconfig',
    mimeType: 'application/octet-stream',
    buffer: Buffer.from('example'),
  })
  await discardDraft(page)
  await open.click()
  await expect(choice).not.toBeChecked()
  await expect(
    form.getByRole('button', { name: 'Replace profile', exact: true }),
  ).toBeDisabled()
})

async function openSubscriptionScope(page: Page) {
  await fixture(page)
  await page.route('**/api/v1/notifications/events', (route) =>
    route.fulfill({
      json: {
        items: [
          { eventType: 'operation.failed', displayName: 'Operation failed' },
        ],
      },
    }),
  )
  await page.goto('/settings/notifications')
  await page.getByRole('button', { name: 'Create subscription' }).click()
  const form = page.getByRole('dialog', { name: 'Create a subscription' })
  await form.getByLabel('HTTPS destination').fill('https://example.test')
  await form.getByLabel('HMAC signing key').fill('fixture-signing-key')
  const proceed = form.getByRole('button', { name: 'Continue' })
  await proceed.click()
  await form
    .getByRole('searchbox', { name: 'Search events' })
    .fill('operation.failed')
  await form.getByRole('checkbox', { name: /Operation failed/u }).check()
  await proceed.click()
  await expect(
    form.getByRole('heading', { name: 'Device scope' }),
  ).toBeVisible()
  return form
}

async function clearSubscriptionSteps(form: ReturnType<Page['getByRole']>) {
  const back = form.getByRole('button', { name: 'Back', exact: true })
  await back.click()
  await form.getByRole('checkbox', { name: /Operation failed/u }).uncheck()
  await back.click()
  await form.getByLabel('HTTPS destination').clear()
  await form.getByLabel('HMAC signing key').clear()
}

test('a subscription still protects a filtered group after the URL is reverted', async ({
  page,
}) => {
  const form = await openSubscriptionScope(page)
  const selected = form.getByRole('checkbox', { name: /^Select /u }).first()
  await selected.check()
  await form.getByRole('searchbox').fill('no such group')
  await expect(selected).toHaveCount(0)
  await clearSubscriptionSteps(form)
  await discardDraft(page)
})

test('removing the only added subscription group makes the form clean again', async ({
  page,
}) => {
  const form = await openSubscriptionScope(page)
  await form
    .getByRole('checkbox', { name: /^Select /u })
    .first()
    .check()
  await form
    .getByRole('button', { name: /^Remove /u })
    .first()
    .click()
  await clearSubscriptionSteps(form)
  await page.keyboard.press('Escape')
  await expect(form).toHaveCount(0)
})

async function installFormFixtures(page: Page) {
  const writes: string[] = []
  await page.route('**/*', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== localOrigin) return route.abort()
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (request.method() !== 'GET') {
      writes.push(url.pathname)
      return route.fulfill({ status: 503 })
    }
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
          role: 'owner',
          ownerAuthority: true,
          capabilities: roleCapabilities.owner,
          scope: 'general',
          idleExpiresAt: '2099-12-10T12:00:00Z',
          absoluteExpiresAt: '2099-12-10T13:00:00Z',
        },
      })
    const response = consoleAnswer(url.pathname, url)
    if (url.pathname === '/api/v1/mdm/builder/types') {
      const catalogue = response as {
        readonly types: readonly Record<string, unknown>[]
      }
      return route.fulfill({
        json: {
          ...catalogue,
          types: catalogue.types.map((type) => ({
            ...type,
            help: 'Configure `Screen Sharing` on a **managed Mac**.',
          })),
        },
      })
    }
    return response === undefined
      ? route.fulfill({ status: 503 })
      : route.fulfill({ json: response })
  })
  return writes
}

test('New operation spaces its fields and aligns the action at the end', async ({
  page,
}) => {
  const writes = await installFormFixtures(page)
  await page.setViewportSize({ width: 1280, height: 800 })
  await page.emulateMedia({ colorScheme: 'dark' })
  await page.goto('/activity?create=1')
  const dialog = page.getByRole('dialog', { name: 'New operation' })
  await expect(
    dialog.getByRole('heading', { name: 'New operation' }),
  ).toBeVisible()
  const kind = dialog.getByLabel('Package kind', { exact: true })
  await expect(kind).toBeVisible()
  const operation = dialog.getByLabel('Operation', { exact: true })
  const parent = (input: typeof kind) =>
    input.locator(
      'xpath=ancestor::*[contains(concat(" ", normalize-space(@class), " "), " ui-field ")][1]',
    )
  const [kindBox, operationBox] = await Promise.all([
    parent(kind).boundingBox(),
    parent(operation).boundingBox(),
  ])
  expect(kindBox).not.toBeNull()
  expect(operationBox).not.toBeNull()
  expect(operationBox!.y - kindBox!.y - kindBox!.height).toBe(16)
  const create = dialog.getByRole('button', {
    name: 'Create operation',
    exact: true,
  })
  const [actionBox, footerBox] = await Promise.all([
    create.boundingBox(),
    create.locator('..').boundingBox(),
  ])
  expect(actionBox).not.toBeNull()
  expect(footerBox).not.toBeNull()
  expect(actionBox!.x + actionBox!.width).toBeCloseTo(
    footerBox!.x + footerBox!.width,
    0,
  )
  expect(writes).toEqual([])
})

test('Upload script places a missing name error on the name field', async ({
  page,
}) => {
  const writes = await installFormFixtures(page)
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/library/scripts')
  await page.getByRole('button', { name: 'Upload script' }).click()
  const dialog = page.getByRole('dialog', { name: 'Upload script' })
  await dialog.getByRole('button', { name: 'Create script' }).click()
  const name = dialog.getByRole('textbox', { name: 'Name', exact: true })
  await expect(name).toHaveAccessibleDescription('Enter a script name.')
  await expect(name).toHaveAttribute('aria-invalid', 'true')
  expect(writes).toEqual([])
})

test('configuration type search presents schema help without Markdown punctuation', async ({
  page,
}) => {
  const writes = await installFormFixtures(page)
  await page.goto('/library/configuration/new')
  await page
    .getByRole('textbox', { name: 'Search types' })
    .fill('Screen Sharing')
  await expect(
    page.getByText('Configure Screen Sharing on a managed Mac.', {
      exact: true,
    }),
  ).toBeVisible()
  expect(writes).toEqual([])
})

test('healthy package details load with no category record or failed reads', async ({
  page,
}) => {
  const writes = await installFormFixtures(page)
  const identity = 'homebrew/core/tree'
  const failed: string[] = []
  page.on('response', (response) => {
    const url = new URL(response.url())
    if (url.pathname.startsWith('/api/') && response.status() >= 400) {
      failed.push(url.pathname)
    }
  })
  await page.route('**/api/v1/package-taxonomy/packages/**', (route) =>
    route.fulfill({ json: null }),
  )
  await page.goto(`/software/packages/formula~${encodeURIComponent(identity)}`)
  await expect(
    page.getByRole('table', { name: `${identity} installations` }),
  ).toBeVisible()
  await expect(
    page.getByText('No category record is available for this package.'),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Edit categories' }),
  ).toHaveCount(0)
  expect(failed).toEqual([])
  expect(writes).toEqual([])
})

for (const [reason, message] of [
  ['group-managed', 'This configuration is published through a group.'],
  ['protected-values', 'This configuration contains a protected value.'],
  [
    'unsupported-editor',
    'The builder does not support editing this configuration.',
  ],
] as const) {
  test(`blocked edit names the configuration and the ${reason} reason`, async ({
    page,
  }) => {
    const writes = await installFormFixtures(page)
    const id = '11111111-1111-4111-8111-111111111111'
    await page.route(`**/api/v1/mdm/declarations/${id}/document`, (route) =>
      route.fulfill({ status: 404, json: { error: 'not_found', reason } }),
    )
    await page.goto(`/library/configuration/declaration/${id}/edit`)
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Edit com.example.screenshare.host',
    )
    await expect(page.getByRole('alert')).toContainText(message)
    await expect(
      page.getByRole('button', { name: 'Save', exact: true }),
    ).toHaveCount(0)
    expect(writes).toEqual([])
  })
}
