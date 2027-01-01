import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer, preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const scriptId = '11111111-1111-4111-8111-111111111111'
const library = '/library/scripts'
const api = '/api/v1/scripts'
const script = {
  id: scriptId,
  name: 'Fixture script',
  description: '',
  latestRevision: 1,
  interpreter: 'zsh',
  executionContext: 'daemon-non-root',
  createdAt: '2026-12-13T10:00:00Z',
  archivedAt: null,
  assignments: 0,
  runs: 0,
  failedRuns: 0,
  latestRevisionApproved: false,
  assignmentList: [],
  revisions: [
    {
      revision: 1,
      interpreter: 'zsh',
      executionContext: 'daemon-non-root',
      createdAt: '2026-12-13T10:00:00Z',
      body: 'true',
      parameters: [],
      timeoutMilliseconds: 45_000,
      outputBytesPerStream: 16_384,
    },
  ],
  agentUpdateNeeded: 0,
  waitingForRoom: 0,
}

for (const flow of [
  {
    open: 'Upload script',
    dialog: 'Upload script',
    submit: 'Create script',
    entry: library,
    save: api,
    initialSeconds: '300',
    runAs: 'root',
    saveAs: 'signed-in-user',
  },
  {
    open: 'New revision',
    dialog: 'New revision for Fixture script',
    submit: 'Publish revision',
    entry: `${library}/${scriptId}`,
    save: `${api}/${scriptId}/revisions`,
    initialSeconds: '45',
    // The stored revision names a user that no Mac runs scripts as any more.
    runAs: '',
    saveAs: 'root',
  },
]) {
  test(
    `${flow.submit} keeps the time-out empty until a replacement is typed`,
    { timeout: 60_000 },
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
      const page = await browser.newPage()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      await page.addInitScript((fixtureOrigin) => {
        if (location.origin === fixtureOrigin)
          document.cookie =
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict'
      }, origin)
      const writes = []
      const drafts = []
      const approvals = []
      const group = {
        id: '22222222-2222-4222-8222-222222222222',
        ownership: null,
        name: 'Test Macs',
        description: null,
        kind: 'dynamic',
        currentRevision: 1,
        memberCount: 1,
        endpointCount: 1,
        createdAt: script.createdAt,
        updatedAt: script.createdAt,
      }
      let current = script
      await page.route(`${origin}/api/v1/**`, async (route) => {
        const request = route.request()
        const { pathname } = new URL(request.url())
        if (request.method() === 'POST' && pathname === flow.save) {
          drafts.push(request.postDataJSON())
          writes.push(request.postDataJSON().timeoutMilliseconds)
          const previous = flow.entry === library ? [] : script.revisions
          const revision = previous.length + 1
          current = {
            ...script,
            latestRevision: revision,
            executionContext: drafts[0].executionContext,
            revisions: [
              { ...script.revisions[0], ...drafts[0], revision },
              ...previous,
            ],
          }
          return route.fulfill({ status: 201, json: current })
        }
        if (
          request.method() === 'PUT' &&
          pathname === `${api}/${scriptId}/assignments`
        ) {
          approvals.push(request.postDataJSON())
          if (approvals.length === 1) return route.fulfill({ status: 400 })
          const assignment = {
            id: '33333333-3333-4333-8333-333333333333',
            groupId: group.id,
            groupName: group.name,
            frequency: 'once',
            intervalSeconds: null,
            retryCount: 0,
            assignedAt: script.createdAt,
          }
          current = {
            ...current,
            assignments: 1,
            assignmentList: [assignment],
            agentUpdateNeeded: 1,
          }
          return route.fulfill({ json: { assignments: [assignment] } })
        }
        if (request.method() === 'GET') {
          if (pathname === '/api/v1/device-groups')
            return route.fulfill({ json: { items: [group], nextCursor: null } })
          if (pathname === `/api/v1/device-groups/${group.id}/rule`)
            return route.fulfill({
              json: {
                rule: {
                  all: [
                    {
                      predicate: {
                        fact: 'installed_package',
                        op: 'present',
                        value: 'homebrew/core/git',
                      },
                    },
                  ],
                },
              },
            })
          if (pathname === `${api}/${scriptId}`)
            return route.fulfill({ json: current })
          if (pathname === api) return route.fulfill({ json: { items: [] } })
          if (pathname === `${api}/${scriptId}/runs`)
            return route.fulfill({ json: { items: [], waitingForUser: [] } })
          if (pathname === `${api}/${scriptId}/scheduled-runs`)
            return route.fulfill({ json: { items: [] } })
        }
        return route.fulfill({ status: 404 })
      })

      await page.goto(
        `${origin}/test/fixtures/script-timeout.fixture.html?entry=${encodeURIComponent(flow.entry)}`,
      )
      await page.getByRole('button', { name: flow.open, exact: true }).click()
      const dialog = page.getByRole('dialog', {
        name: flow.dialog,
        exact: true,
      })
      if (flow.entry === library) {
        await dialog
          .getByRole('textbox', { name: 'Name', exact: true })
          .fill('Fixture script')
        await dialog.getByRole('textbox', { name: 'Script body' }).fill('true')
      }
      const field = dialog.getByRole('spinbutton', {
        name: 'Time-out (seconds)',
      })
      const submit = dialog.getByRole('button', {
        name: flow.submit,
        exact: true,
      })
      const interpreter = dialog.getByLabel('Interpreter')
      const pythonNeeds = dialog.getByText(/Homebrew's Python is never used/u)
      await expect(pythonNeeds).toHaveCount(0)
      await interpreter.selectOption('python3')
      await expect(pythonNeeds).toBeVisible()
      await interpreter.selectOption('zsh')
      await expect(pythonNeeds).toHaveCount(0)
      const runAs = dialog.getByLabel('Run as')
      await expect(runAs).toHaveValue(flow.runAs)
      await expect(runAs.locator('option:not([disabled])')).toHaveText([
        'Root',
        'Signed-in user',
      ])
      await expect(
        dialog.getByText(/Root can change anything on the Mac/u),
      ).toBeVisible()
      // A script for the signed-in user can wait, and its result is their word.
      const waits = dialog.getByText(/waits until someone is signed in/u)
      await runAs.selectOption('root')
      await expect(waits).toHaveCount(0)
      await runAs.selectOption('signed-in-user')
      await expect(waits).toBeVisible()
      await expect(
        dialog.getByText(/alter its output, so its result is not proof/u),
      ).toBeVisible()
      await runAs.selectOption('root')
      await expect(field).toHaveValue(flow.initialSeconds)
      await field.fill('')
      await expect(field).toHaveValue('')
      await submit.click()
      await expect(field).toHaveAccessibleDescription(
        /Time-out must be between/u,
      )
      await expect(field).toHaveAttribute('aria-invalid', 'true')
      await expect(field).toHaveValue('')
      assert.deepEqual(writes, [])

      // Root code under Homebrew's folder is code its service account can change.
      const body = dialog.getByRole('textbox', { name: 'Script body' })
      const handsOverRoot = dialog.getByText(/gives that account root/u)
      await body.fill('/opt/homebrew/bin/brew list')
      await expect(handsOverRoot).toBeVisible()
      await runAs.selectOption('signed-in-user')
      await expect(handsOverRoot).toHaveCount(0)
      await runAs.selectOption('root')
      await body.fill('true')
      await expect(handsOverRoot).toHaveCount(0)
      await runAs.selectOption(flow.saveAs)
      // Parameters use the reserved prefix.
      await dialog.getByRole('button', { name: 'Add parameter' }).click()
      await expect(
        dialog.getByRole('textbox', { name: 'Name' }).last(),
      ).toHaveValue('PARAM_')
      // A value is typed, or the server fills it in from each Mac.
      const source = dialog.getByLabel('Value from')
      const typed = dialog.getByRole('textbox', { name: 'Value', exact: true })
      await typed.fill('typed by mistake')
      await source.selectOption({ label: "Assigned user's email address" })
      await expect(typed).toHaveCount(0)
      await expect(
        dialog.getByText(/no assigned user.*the variable is empty/u),
      ).toBeVisible()
      await source.selectOption({ label: 'Typed here' })
      await expect(typed).toHaveValue('')
      await dialog.getByRole('button', { name: /^Remove/u }).click()
      await dialog.getByRole('button', { name: 'Add parameter' }).click()
      await dialog
        .getByRole('textbox', { name: 'Name' })
        .last()
        .fill('PARAM_MAC')
      await source.selectOption({ label: 'Device name' })
      await field.pressSequentially('90')
      await expect(field).toHaveValue('90')
      await submit.click()
      await expect(dialog).toBeHidden()
      assert.deepEqual(writes, [90_000])
      assert.equal(drafts[0].executionContext, flow.saveAs)
      const userScript = flow.saveAs === 'signed-in-user'
      await expect(
        page.getByText(/waits until someone is signed in/u),
      ).toHaveCount(userScript ? 1 : 0)
      assert.deepEqual(drafts[0].parameters, [
        { name: 'PARAM_MAC', value: '', source: 'device_name' },
      ])
      await expect(
        page.getByText(/Device name, filled in for each Mac/u),
      ).toHaveCount(1)
      await expect(
        page.getByText(/No Mac runs this revision until you approve it/u),
      ).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'Run now', exact: true }),
      ).toBeVisible()
      await page.getByRole('button', { name: 'Review assignments' }).click()
      await page.getByRole('button', { name: 'Add group' }).click()
      await page.locator('#assign-group-0').selectOption(group.id)
      // A Mac can put itself in this group by what it reports.
      const selfReported = page.getByText(/reads facts that a Mac reports/u)
      await expect(selfReported).toBeVisible()
      await expect(
        page.getByText(/signed-in user can change an attribute/u),
      ).toBeVisible()
      await expect(
        page.getByText(
          userScript
            ? /then runs there as the signed-in user/u
            : /then runs there as root/u,
        ),
      ).toBeVisible()
      await expect(page.locator('#assign-retry-0')).toBeEnabled()
      const approve = page.getByRole('button', {
        name: `Approve revision ${current.latestRevision}`,
      })
      await approve.click()
      await expect(page.getByRole('alert')).toBeVisible()
      await approve.click()
      await expect(page.getByRole('link', { name: group.name })).toBeVisible()
      await expect(selfReported).toBeVisible()
      await expect(
        page.getByText('Update the agent to run scripts.', { exact: true }),
      ).toBeVisible()
      assert.deepEqual(
        approvals,
        Array.from({ length: 2 }, () => ({
          assignments: [
            {
              groupId: group.id,
              frequency: 'once',
              intervalSeconds: 0,
              retryCount: 0,
              approvedRevision: current.latestRevision,
            },
          ],
        })),
      )
      await page
        .getByRole('button', { name: 'New revision', exact: true })
        .click()
      await expect(
        page
          .getByRole('dialog', { name: 'New revision for Fixture script' })
          .getByLabel('Run as'),
      ).toHaveValue(flow.saveAs)
    },
  )
}

test(
  'Browser Back restores the Scripts search and sort after opening a record',
  { timeout: 60_000 },
  async (t) => {
    // Exercise the real router's browser history. The time-out fixture uses a memory router.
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
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const { revisions, assignmentList, ...summary } = script
    const newer = {
      ...summary,
      id: '22222222-2222-4222-8222-222222222222',
      name: 'Fixture validation',
      createdAt: '2026-12-14T10:00:00Z',
    }
    const other = {
      ...summary,
      id: '33333333-3333-4333-8333-333333333333',
      name: 'Inventory',
      createdAt: '2026-12-12T10:00:00Z',
    }
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin || request.method() !== 'GET')
        return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      switch (url.pathname) {
        case '/api/v1/session':
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              authenticated: true,
              userId: '44444444-4444-4444-8444-444444444444',
              displayName: 'Fixture operator',
              role: 'admin',
              ownerAuthority: false,
              scope: 'general',
              capabilities: ['scripts.run'],
              idleExpiresAt: '2099-01-01T01:00:00Z',
              absoluteExpiresAt: '2099-01-01T02:00:00Z',
            },
          })
        case api:
          return route.fulfill({ json: { items: [other, newer, summary] } })
        case `${api}/${scriptId}`:
          return route.fulfill({
            json: { ...summary, revisions, assignmentList },
          })
        case `${api}/${scriptId}/runs`:
          return route.fulfill({ json: { items: [], waitingForUser: [] } })
        default:
          return route.fulfill({ status: 404, json: {} })
      }
    })
    await page.goto(`${origin}${library}`)
    const table = page.getByRole('table', { name: 'Managed scripts' })
    const names = table.getByRole('link')
    const search = page.getByPlaceholder('Search scripts')
    const initial = [newer.name, script.name, other.name]
    await expect(names).toHaveText(initial)
    await search.fill('Fixture')
    await expect(names).toHaveText([newer.name, script.name])
    await table.getByRole('button', { name: 'Script', exact: true }).click()
    await expect(names).toHaveText([script.name, newer.name])
    await names.first().click()
    await expect(page).toHaveURL(`${origin}${library}/${scriptId}`)
    await expect(
      page.getByRole('heading', { name: script.name, exact: true }),
    ).toBeVisible()
    await page.goBack()
    await expect(search).toHaveValue('Fixture')
    await expect(names).toHaveText([script.name, newer.name])
    // Revisiting the same URL here reloads the saved history entry.
    // Leave the list before starting a fresh visit.
    await page.goForward()
    await expect(page).toHaveURL(`${origin}${library}/${scriptId}`)
    await expect(
      page.getByRole('heading', { name: script.name, exact: true }),
    ).toBeVisible()
    await page.goto(`${origin}${library}`)
    await expect(search).toHaveValue('')
    await expect(names).toHaveText(initial)
  },
)
