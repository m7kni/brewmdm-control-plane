import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const groupId = '11111111-1111-4111-8111-111111111111'
const actorId = '22222222-2222-4222-8222-222222222222'
const zebraId = '33333333-3333-4333-8333-333333333333'
const alpineId = '44444444-4444-4444-8444-444444444444'
const unknownId = '55555555-5555-4555-8555-555555555555'
const saved = '2026-12-01T10:00:00Z'
const group = {
  id: groupId,
  name: 'Fixture roster',
  description: null,
  kind: 'static',
  ownership: null,
  currentRevision: 22,
  memberCount: 3,
  endpointCount: 3,
  createdAt: saved,
  updatedAt: saved,
}
const apiPath = `/api/v1/device-groups/${groupId}`
const endpointMembers = [
  {
    endpointId: zebraId,
    name: 'Zebra Mac',
    platform: 'macos',
    liveness: 'stale',
  },
  {
    endpointId: alpineId,
    name: 'Alpine Mac',
    platform: 'macos',
    liveness: 'current',
  },
]
const assignments = [
  { id: zebraId, kind: 'profile', name: 'Zebra toolkit', relation: 'included' },
  { id: alpineId, kind: 'app', name: 'Alpine toolkit', relation: 'excluded' },
]

function revision(number) {
  return {
    groupId,
    revision: number,
    name: number === 2 ? 'Archived pilot' : group.name,
    description: null,
    membershipDigest: 'a'.repeat(43),
    endpointIds: number === 1 ? [] : [zebraId, alpineId, unknownId],
    mdmMembers: [],
    createdByUserId: actorId,
    createdAt: saved,
  }
}

function firstColumn(table) {
  return table.locator('tbody tr td:first-child')
}

async function sortBy(table, column, direction) {
  const header = table.getByRole('columnheader', { name: column, exact: true })
  await header.getByRole('button', { name: column, exact: true }).click()
  await expect(header).toHaveAttribute('aria-sort', direction)
}

async function checkInitialDensity(
  t,
  label,
  table,
  controls,
  viewport = { width: 1440, height: 900 },
) {
  const page = table.page()
  const rows = table.locator('tbody tr')
  await page.evaluate(() => document.fonts.ready.then(() => undefined))
  // IntersectionObserver includes clipping by the table and workspace scrollers.
  const geometry = await rows.evaluateAll(
    (rows) =>
      new Promise((resolve) => {
        const observer = new IntersectionObserver(
          (entries) => {
            observer.disconnect()
            const { top, bottom } = rows[0].getBoundingClientRect()
            resolve({
              firstRowTop: top,
              firstRowBottom: bottom,
              wholeRows: entries.filter(
                ({ intersectionRatio }) => intersectionRatio >= 0.999,
              ).length,
            })
          },
          { threshold: 0.999 },
        )
        rows.forEach((row) => observer.observe(row))
      }),
  )
  const frame = await table.evaluate((element) => {
    let unscrolled = scrollY === 0 && scrollX === 0
    for (let node = element; node !== null; node = node.parentElement) {
      unscrolled &&= node.scrollTop === 0 && node.scrollLeft === 0
    }
    return {
      width: innerWidth,
      height: innerHeight,
      scale: devicePixelRatio,
      unscrolled,
    }
  })
  t.diagnostic(`${label} density ${JSON.stringify({ ...frame, ...geometry })}`)
  assert.deepEqual(frame, {
    ...viewport,
    scale: 1,
    unscrolled: true,
  })
  assert.ok(
    geometry.wholeRows > 0,
    `${label}: no complete data row in the initial viewport`,
  )
  await expect(rows.first()).toBeInViewport({ ratio: 0.999 })
  for (const control of controls) {
    await expect(control).toBeVisible()
    await expect(control).toBeInViewport({ ratio: 0.999 })
  }
}

test(
  'group list marks partial assignments as not counted for each role',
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

    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const layer = {
      id: zebraId,
      kind: 'profile-layer',
      name: 'Fixture standalone layer',
      relation: 'targeted',
    }
    const directGroup = { ...group, id: alpineId, name: 'Fixture direct group' }
    const choicesPath = '/api/v1/mdm/cohorts/sources'
    let owner = true
    let choicesFailed = false
    let choicesReads = 0
    let assignedReads = 0
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      const path = url.pathname
      if (!path.startsWith('/api/')) return route.continue()
      if (request.method() !== 'GET') return route.abort()
      if (path === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: owner ? actorId : unknownId,
            displayName: 'Fixture operator',
            role: owner ? 'owner' : 'auditor',
            ownerAuthority: owner,
            capabilities: owner
              ? [
                  'device-groups.read',
                  'fleet.read',
                  'operations.read',
                  'brewfiles.manage',
                ]
              : ['device-groups.read'],
            scope: 'general',
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })
      if (path === '/api/v1/device-groups')
        return route.fulfill({
          json: { items: [group, directGroup], nextCursor: null },
        })
      if (path === choicesPath) {
        choicesReads++
        if (choicesFailed) return route.fulfill({ status: 503, json: {} })
        return route.fulfill({
          json: {
            asOf: saved,
            complete: true,
            sources: [
              { id: zebraId, kind: 'profile', name: 'Fixture toolkit' },
            ],
            devices: [],
            groups: [],
            workloads: [
              {
                id: zebraId,
                kind: 'profile',
                sourceId: zebraId,
                includeGroups: [directGroup.id],
                excludeGroups: [],
              },
            ],
          },
        })
      }
      if (path === '/api/v1/brewfiles')
        return route.fulfill({ json: { items: [] } })
      if (path === '/api/v1/mdm/builder/library')
        return route.fulfill({
          json: { status: 'empty', readAt: saved, items: [] },
        })
      if (path === apiPath)
        return route.fulfill({
          json: {
            result: {
              group,
              revision: revision(group.currentRevision),
              replayed: false,
              endpointMembers,
            },
          },
        })
      if (path === `${apiPath}/assigned-items`) {
        assignedReads++
        return route.fulfill({
          json: {
            groupId,
            items: owner ? [layer] : [],
            restricted: !owner,
            truncated: false,
          },
        })
      }
      return route.fulfill({ status: 404, json: { error: 'not-found' } })
    })

    const list = page.getByRole('table', { name: 'Saved device groups' })
    const row = (name) => list.getByRole('row').filter({ hasText: name })
    const layerGroup = row(group.name)
    const direct = row(directGroup.name)
    const assignedLink = layerGroup.getByRole('link', { name: 'Not counted' })
    const table = page.getByRole('table', {
      name: 'Items assigned to this group',
    })

    await page.goto(`${origin}/devices/groups`)
    await expect(direct).toContainText(
      'Fixture toolkit (Configuration profile)',
    )
    await expect(layerGroup).toContainText('Not counted')
    await expect(direct).toContainText('Not counted')
    await expect(layerGroup).toContainText('Layers are not included')
    await expect(
      list.getByRole('cell', { name: 'None', exact: true }),
    ).toHaveCount(0)
    assert.equal(assignedReads, 0)

    await assignedLink.click()
    await expect(table.getByText(layer.name, { exact: true })).toBeVisible()
    await expect(table.getByText('Standing profile layer')).toBeVisible()

    choicesFailed = true
    await page.goto(`${origin}/devices/groups`)
    await page
      .getByRole('button', { name: 'Assignment coverage notes' })
      .click()
    await expect(
      page.getByText(/assigned to groups could not be loaded/u),
    ).toBeVisible()
    await expect(assignedLink).toBeVisible()
    await expect(direct).toContainText('Not counted')
    await expect(direct).not.toContainText('Fixture toolkit')

    const priorReads = choicesReads
    owner = false
    await page.goto(`${origin}/devices/groups`)
    await page
      .getByRole('button', { name: 'Assignment coverage notes' })
      .click()
    await expect(
      page.getByText(/Your role cannot read the profiles/u),
    ).toBeVisible()
    await expect(layerGroup).toContainText('Layers are not included')
    await expect(direct).toContainText('Not counted')
    await assignedLink.click()
    await expect(
      table.getByText('No assignments to show for this group.'),
    ).toBeVisible()
    await expect(table.getByText(layer.name, { exact: true })).toHaveCount(0)
    assert.equal(choicesReads, priorReads)
  },
)

test(
  'group record controls sort loaded rows and keep search during reads',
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
    const page = await browser.newPage({
      serviceWorkers: 'block',
      viewport: { width: 1440, height: 900 },
      deviceScaleFactor: 1,
    })
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const assignedGate = Promise.withResolvers()
    const partialAssignedGate = Promise.withResolvers()
    const historyGate = Promise.withResolvers()
    const earlierGate = Promise.withResolvers()
    t.after(() => {
      assignedGate.resolve()
      partialAssignedGate.resolve()
      historyGate.resolve()
      earlierGate.resolve()
    })
    let settingsReads = 0
    let deletionConflict
    let deletionRevision
    let assignedState = 'complete'
    let currentRevision = group.currentRevision
    let ownership = null
    let duplicate = false
    const historyReads = new Set()
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      const path = url.pathname
      if (url.origin !== origin) return route.abort()
      if (path === apiPath && request.method() === 'DELETE') {
        deletionRevision = request.headers()['if-match']
        return route.fulfill({ status: 409, json: deletionConflict })
      }
      if (path === `${apiPath}/revisions` && request.method() === 'POST')
        return route.fulfill({
          status: 409,
          json: { error: 'stale-group-revision' },
        })
      if (path === `${apiPath}/app-removals`)
        return route.fulfill({ json: { apps: [], atLeast: false } })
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
              'device-groups.read',
              'device-groups.manage',
              'governance.read',
              'fleet-config:plan',
            ],
            scope: 'general',
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })
      if (path === '/api/v1/settings/runtime') {
        settingsReads++
        return route.fulfill({
          json: { settings: [], features: [], writeAvailable: false },
        })
      }
      if (path === '/api/v1/device-groups')
        return route.fulfill({ json: { items: [group], nextCursor: null } })
      if (path === apiPath)
        return route.fulfill({
          headers: { 'BrewMDM-Endpoint-Members-Incomplete': 'true' },
          json: {
            result: {
              group: { ...group, currentRevision, ownership },
              revision: revision(currentRevision),
              replayed: false,
              endpointMembers: duplicate
                ? endpointMembers.map((member) => ({
                    ...member,
                    name: 'Lab Mac',
                  }))
                : endpointMembers,
            },
          },
        })
      if (path === `/api/v1/mdm/device-groups/${groupId}/layer-priority`)
        return route.fulfill({
          json: {
            groupId,
            priority: 20,
            priorityRevision: 1,
            setInGit: ownership !== null,
          },
        })
      if (path === `${apiPath}/assigned-items`) {
        await (assignedState === 'partial' ? partialAssignedGate : assignedGate)
          .promise
        if (assignedState === 'failed')
          return route.fulfill({ status: 503, json: {} })
        const partial = assignedState === 'partial'
        return route.fulfill({
          json: {
            groupId,
            restricted: partial,
            truncated: partial,
            items: assignedState === 'empty' ? [] : assignments,
          },
        })
      }
      if (path.startsWith(`${apiPath}/revisions/`)) {
        const number = Number(path.split('/').at(-1))
        historyReads.add(number)
        // Revision 2 is already read as the baseline for the initial window.
        await (number === 1 ? earlierGate : historyGate).promise
        return route.fulfill({ json: { revision: revision(number) } })
      }
      return route.fulfill({ status: 404, json: { error: 'not-found' } })
    })

    await page.goto(`${origin}/devices/groups`)
    const groupList = page.getByRole('table', { name: 'Saved device groups' })
    await groupList
      .getByRole('button', { name: group.name + ' actions', exact: true })
      .click()
    await expect(
      page.getByRole('menuitem', { name: 'Copy group ID', exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('menuitem', { name: 'View devices', exact: true }),
    ).toHaveAttribute('href', '/devices?groupId=' + group.id)
    await expect(
      page.getByRole('menuitem', { name: 'Diagnostics', exact: true }),
    ).toHaveCount(0)
    await page.keyboard.press('Escape')
    await groupList.getByRole('link', { name: group.name, exact: true }).click()
    // Ownership reads beside the group name, without joining the heading.
    await expect(
      page.getByRole('heading', { level: 1, name: group.name, exact: true }),
    ).toBeVisible()
    await expect(page.locator('.console-page-header__title-row')).toContainText(
      'Unmanaged',
    )
    const tabs = page.getByRole('navigation', { name: 'Group sections' })
    await tabs.getByRole('link', { name: 'Assigned items' }).click()
    const assignedSearch = page.getByRole('searchbox', {
      name: 'Search assigned items',
    })
    const assignedTable = page.getByRole('table', {
      name: 'Items assigned to this group',
    })
    const deleteGroup = page.getByRole('button', {
      name: 'Delete group',
      exact: true,
    })
    const restricted = page.getByText(
      /some types of assignment cannot be shown/iu,
    )
    const truncated = page.getByText(/some visible assignments did not fit/iu)
    const revise = page.getByRole('link', { name: 'Revise assignments' })
    const assignment = assignedTable.getByRole('link', {
      name: 'Zebra toolkit',
    })
    try {
      await expect(page.getByText('Loading assigned items…')).toBeVisible()
      await expect(assignedSearch).toBeVisible()
      await expect(assignedTable).toHaveCount(0)
      await expect(deleteGroup).toHaveCount(0)
    } finally {
      assignedGate.resolve()
    }
    await expect(firstColumn(assignedTable)).toHaveText([
      'Zebra toolkit',
      'Alpine toolkit',
    ])
    await t.test('Assigned items initial desktop density', async (t) => {
      await expect(assignedSearch).toHaveValue('')
      await expect(assignedTable.locator('tbody tr').first()).toContainText(
        'Configuration profile',
      )
      await expect(assignedTable.locator('tbody tr').first()).toContainText(
        'Included',
      )
      await expect(restricted).toHaveCount(0)
      await expect(truncated).toHaveCount(0)
      await checkInitialDensity(t, 'Assigned items', assignedTable, [
        assignedSearch,
        revise,
        assignment,
      ])
    })

    assignedState = 'partial'
    try {
      await page.reload()
      await expect(page.getByText('Loading assigned items…')).toBeVisible()
      await assignedSearch.fill('toolkit')
      await expect(assignedTable).toHaveCount(0)
      await expect(deleteGroup).toHaveCount(0)
    } finally {
      partialAssignedGate.resolve()
    }
    await expect(restricted).toBeVisible()
    await expect(truncated).toBeVisible()
    await t.test(
      'Assigned items partial data notices are in frame',
      async () => {
        await expect(restricted).toBeInViewport({ ratio: 0.999 })
        await expect(truncated).toBeInViewport({ ratio: 0.999 })
      },
    )
    await expect(
      page.getByText('Showing 2 of 2 loaded assignments.'),
    ).toBeVisible()
    await sortBy(assignedTable, 'Item', 'ascending')
    await expect(firstColumn(assignedTable)).toHaveText([
      'Alpine toolkit',
      'Zebra toolkit',
    ])
    await sortBy(assignedTable, 'Item', 'descending')
    await expect(firstColumn(assignedTable)).toHaveText([
      'Zebra toolkit',
      'Alpine toolkit',
    ])
    await expect(assignment).toHaveAttribute('href', '/library')

    await tabs.getByRole('link', { name: 'History' }).click()
    const historySearch = page.getByRole('searchbox', {
      name: 'Search revisions',
    })
    const historyTable = page.getByRole('table', { name: 'Group revisions' })
    const earlier = page.getByRole('button', { name: 'Show earlier revisions' })
    try {
      await expect(page.getByText('Loading revisions…')).toBeVisible()
      await expect(historyTable).toHaveCount(0)
    } finally {
      historyGate.resolve()
    }
    const historyLimit = page.getByText(
      /only loaded revisions are searched and sorted/iu,
    )
    await expect(historyLimit).toBeVisible()
    await expect(firstColumn(historyTable).first()).toHaveText(
      String(currentRevision),
    )
    await t.test('History initial desktop density', async (t) => {
      await expect(historySearch).toHaveValue('')
      await expect(historyTable.locator('tbody tr').first()).toContainText(
        group.name,
      )
      await expect(historyTable.locator('tbody tr').first()).toContainText(
        'No membership change',
      )
      await expect(earlier).toBeEnabled()
      await checkInitialDensity(t, 'History', historyTable, [
        historySearch,
        historyLimit,
      ])
      await expect(
        earlier,
        'History: Show earlier revisions must be visible without scrolling',
      ).toBeInViewport({ ratio: 0.999 })
    })
    const readsBeforeSort = new Set(historyReads)
    await sortBy(historyTable, 'Revision', 'ascending')
    assert.deepEqual(
      historyReads,
      readsBeforeSort,
      'sorting must not fetch earlier pages',
    )
    try {
      await earlier.click()
      await expect(earlier).toBeDisabled()
      await historySearch.fill('Archived pilot')
      await expect(
        historyTable.getByText('No loaded revisions match this search.'),
      ).toBeVisible()
    } finally {
      earlierGate.resolve()
    }
    const archived = historyTable.getByRole('row', { name: /Archived pilot/u })
    await expect(archived).toContainText('3 added, 0 removed')
    await expect(archived).toContainText(actorId)
    await page.getByRole('button', { name: 'Clear search' }).click()
    await expect(firstColumn(historyTable).first()).toHaveText('1')
    await expect(firstColumn(historyTable).last()).toHaveText('22')
    await expect(earlier).toHaveCount(0)

    await page.goBack()
    await expect(assignedSearch).toHaveValue('toolkit')
    await expect(firstColumn(assignedTable)).toHaveText([
      'Zebra toolkit',
      'Alpine toolkit',
    ])
    assignedState = 'empty'
    await page.reload()
    await expect(assignedSearch).toHaveValue('toolkit')
    await expect(
      assignedTable.getByText('Nothing is assigned to this group.'),
    ).toBeVisible()
    await expect(deleteGroup).toBeVisible()
    await t.test(
      'delete distinguishes enrolment history, enabled rollout and stale revision',
      async () => {
        await deleteGroup.click()
        const confirm = page.getByRole('button', {
          name: 'Confirm delete group',
        })
        const alert = page.getByRole('alert').filter({ hasText: /group/iu })
        deletionConflict = {
          error: 'group-in-use',
          reason: 'agent-enrolment-history',
        }
        await confirm.click()
        await expect(alert).toContainText(/agent enrolment/iu)
        await expect(alert).toContainText(/keep this group/iu)
        await expect(alert).not.toContainText(/assignments/iu)
        assert.equal(deletionRevision, `"${currentRevision}"`)
        deletionConflict = {
          error: 'group-in-use',
          reason: 'agent-rollout-enabled',
        }
        await confirm.click()
        await expect(alert).toContainText(/automatic agent rollout/iu)
        deletionConflict = { error: 'stale-group-revision' }
        await confirm.click()
        await expect(alert).toContainText(/group changed/iu)
        deletionConflict = {
          error: 'group-in-use',
          reason: 'unknown',
          cause: 'untrusted detail',
        }
        await confirm.click()
        await expect(alert).toContainText(/in use/iu)
        await expect(alert).not.toContainText(
          /untrusted detail|agent enrolment/iu,
        )
      },
    )
    assignedState = 'failed'
    await page.reload()
    await expect(assignedSearch).toHaveValue('toolkit')
    await expect(
      page
        .getByRole('alert')
        .filter({ hasText: 'Assigned items could not be loaded.' }),
    ).toBeVisible()
    await expect(assignedTable).toHaveCount(0)
    await expect(deleteGroup).toHaveCount(0)
    await expect(revise).toBeVisible()

    await tabs.getByRole('link', { name: 'Members' }).click()
    const members = page.getByRole('table', { name: 'Group members' })
    const memberSearch = page.getByRole('searchbox', { name: 'Search members' })
    await sortBy(members, 'Device', 'ascending')
    await expect(firstColumn(members)).toHaveText([
      'Alpine Mac',
      'Unknown device',
      'Zebra Mac',
    ])
    await expect(
      page.getByText(/display details for some agent devices did not fit/iu),
    ).toBeVisible()
    await memberSearch.fill('mac')
    await expect(firstColumn(members)).toHaveText(['Alpine Mac', 'Zebra Mac'])
    await expect(
      members.getByRole('link', { name: 'Alpine Mac' }),
    ).toHaveAttribute('href', `/devices/${alpineId}`)
    await expect(
      page.getByRole('link', { name: /Review devices for bulk actions/u }),
    ).toHaveAttribute('href', `/devices?groupId=${groupId}`)
    await expect(
      page.getByText(/Across all 3 membership records/),
    ).toBeVisible()
    const remove = members.getByRole('button', { name: 'Remove Alpine Mac' })
    await remove.click()
    const reload = page.getByRole('button', { name: 'Reload membership' })
    await expect(reload).toBeVisible()
    await expect(remove).toBeDisabled()
    currentRevision++
    await reload.click()
    await expect(remove).toBeEnabled()
    await expect(memberSearch).toHaveValue('mac')
    await expect(firstColumn(members)).toHaveText(['Alpine Mac', 'Zebra Mac'])

    await t.test(
      'Members leads with counts and named devices at laptop width',
      async () => {
        duplicate = true
        await page.setViewportSize({ width: 1280, height: 720 })
        for (const scheme of ['light', 'dark']) {
          await page.emulateMedia({ colorScheme: scheme })
          await page.goto(`${origin}/devices/groups/${groupId}`)
          const section = page.locator('.group-record__summary')
          await expect(section.locator('div').first()).toHaveText('Members3')
          await expect(
            tabs.getByRole('link', { name: 'Members' }),
          ).toHaveAttribute('aria-current', 'page')
          await expect(
            members.getByRole('link', { name: 'Lab Mac', exact: true }),
          ).toHaveCount(2)
          await expect(
            members.getByText(`Agent record ${alpineId.slice(-8)}`, {
              exact: true,
            }),
          ).toBeVisible()
          await expect(
            members.getByText(`Agent record ${zebraId.slice(-8)}`, {
              exact: true,
            }),
          ).toBeVisible()
          await expect(
            members.locator(`a[href="/devices/${alpineId}"]`),
          ).toHaveText('Lab Mac')
          await expect(
            members.locator(`a[href="/devices/${zebraId}"]`),
          ).toHaveText('Lab Mac')
          for (const id of [alpineId, zebraId]) {
            const link = members.locator(`a[href="/devices/${id}"]`)
            await expect(
              link,
              'a keyboard user can distinguish same-name member links',
            ).toHaveAccessibleDescription(`Agent record ${id.slice(-8)}`)
          }
          await checkInitialDensity(
            t,
            `Members ${scheme}`,
            members,
            [memberSearch],
            { width: 1280, height: 720 },
          )
        }
        duplicate = false
        await page.setViewportSize({ width: 1440, height: 900 })
      },
    )

    // While Git owns the group, its members are listed but cannot be changed,
    // and the page says why.
    ownership = {
      state: 'code-owned',
      resourceKey: 'fixture-roster',
      sourceRevision: 'a'.repeat(40),
      bundleDigest: 'b'.repeat(64),
      receiptId: zebraId,
      tokenId: alpineId,
      lastApply: saved,
      drift: 'in-sync',
      version: 1,
    }
    await page.reload()
    await expect(
      page.getByText('Managed in code', { exact: true }),
    ).toBeVisible()
    await page
      .getByRole('button', { name: 'Edit profile layer priority' })
      .click()
    await expect(
      page.getByText('20 (read-only: set in Git)', { exact: true }),
    ).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(members.locator('tbody tr').first()).toBeVisible()
    await expect(members.getByRole('button', { name: /^Remove/u })).toHaveCount(
      0,
    )

    // Planning is a Library task and does not load the Settings directory.
    await page.getByRole('button', { name: 'Group ownership and Git' }).click()
    const readsBeforePlan = settingsReads
    await page.getByRole('link', { name: 'Plan changes from Git' }).click()
    await expect(page).toHaveURL(`${origin}/library/change-review#git-plan`)
    const plan = page.getByRole('heading', { name: 'Plan changes from Git' })
    await expect(plan).toBeInViewport()
    await expect(
      page.getByRole('button', { name: 'Prepare plan' }),
    ).toBeVisible()
    assert.equal(settingsReads, readsBeforePlan)
  },
)

test(
  'an Admin can propose a Git group change from the group list and retain a refused draft',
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
    const owned = {
      ...group,
      kind: 'dynamic',
      ownership: {
        state: 'code-owned',
        resourceKey: 'fixture-group',
        sourceRevision: 'a'.repeat(40),
        bundleDigest: 'b'.repeat(64),
        receiptId: zebraId,
        tokenId: alpineId,
        lastApply: saved,
        drift: 'in-sync',
        version: 1,
      },
    }
    let enabled = false
    let needsReplacement = false
    const requests = []
    const proposalStarted = Promise.withResolvers()
    const finishProposal = Promise.withResolvers()
    t.after(() => finishProposal.resolve())
    const suspensionStarted = Promise.withResolvers()
    const finishSuspension = Promise.withResolvers()
    t.after(() => finishSuspension.resolve())
    const suspensions = []
    const rule = {
      predicate: { fact: 'architecture', op: 'equals', value: 'arm64' },
    }
    const draft = {
      repository: 'example/config',
      ref: 'main',
      environment: 'prod',
      shared: true,
      commit: 'c'.repeat(40),
      revision: 'f'.repeat(64),
      spec: { name: 'Name from Git', rule },
    }
    const pull = 'https://github.com/example/config/pull/17'
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      const path = url.pathname
      if (url.origin !== origin) return route.abort()
      if (!path.startsWith('/api/')) return route.continue()
      if (path === `/api/v1/fleet-config/git-groups/${groupId}/proposal`) {
        if (request.method() === 'GET') return route.fulfill({ json: draft })
        requests.push(request.postDataJSON())
        if (requests.length === 1)
          return route.fulfill({
            status: 409,
            json: { cause: 'The Git branch has changed.' },
          })
        if (requests.length === 2)
          return route.fulfill({
            status: 422,
            json: { cause: 'GitHub refused this proposal.' },
          })
        proposalStarted.resolve()
        await finishProposal.promise
        return route.fulfill({ status: 201, json: { url: pull } })
      }
      if (
        path === `/api/v1/fleet-config/ownership/group/${groupId}/suspend` &&
        request.method() === 'POST'
      ) {
        suspensions.push(request.postDataJSON())
        suspensionStarted.resolve()
        await finishSuspension.promise
        owned.ownership = {
          ...owned.ownership,
          state: 'suspended',
          drift: 'suspended',
          version: 2,
        }
        return route.fulfill({ json: { ownership: owned.ownership } })
      }
      if (request.method() !== 'GET') return route.abort()
      if (path === '/api/v1/session')
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: actorId,
            displayName: 'Example Editor',
            role: 'admin',
            ownerAuthority: false,
            capabilities: [
              'fleet.read',
              'device-groups.read',
              'device-groups.manage',
              'governance.read',
              'fleet-config:plan',
              'fleet-config:apply',
            ],
            scope: 'general',
            idleExpiresAt: '2099-12-10T12:00:00Z',
            absoluteExpiresAt: '2099-12-10T12:00:00Z',
          },
        })
      if (path === '/api/v1/device-groups')
        return route.fulfill({ json: { items: [owned], nextCursor: null } })
      if (path === apiPath)
        return route.fulfill({
          json: {
            result: {
              group: owned,
              revision: revision(group.currentRevision),
              replayed: false,
              endpointMembers,
            },
          },
        })
      if (path === '/api/v1/settings/git-proposal-token')
        return route.fulfill({
          json: { saved: enabled, revision: 1, needsReplacement },
        })
      if (path === '/api/v1/device-groups/rule/options')
        return route.fulfill({
          json: {
            options: [
              {
                fact: 'architecture',
                operators: ['equals'],
                label: 'Architecture',
                category: 'Hardware',
                valueKind: 'choice',
                choices: [
                  { value: 'arm64', label: 'Apple silicon' },
                  { value: 'x86_64', label: 'Intel' },
                ],
                valuelessOperators: [],
                parameter: null,
                unit: '',
                source: 'Agent',
              },
            ],
          },
        })
      return route.fulfill({ status: 404, json: { error: 'not-found' } })
    })
    await page.goto(`${origin}/devices/groups`)
    await page
      .getByRole('table', { name: 'Saved device groups' })
      .getByRole('link', { name: group.name, exact: true })
      .click()
    const ownership = page.getByRole('button', {
      name: 'Group ownership and Git',
    })
    await ownership.click()
    const start = page.getByRole('button', { name: 'Propose a change' })
    await expect(
      page.getByRole('link', { name: 'Save a proposal token' }),
    ).toHaveAttribute('href', '/settings/features#git-proposal-token')
    await expect(start).toHaveCount(0)
    enabled = true
    needsReplacement = true
    await page.reload()
    await ownership.click()
    await expect(
      page.getByRole('link', { name: 'Save a proposal token' }),
    ).toBeVisible()
    await expect(start).toHaveCount(0)
    needsReplacement = false
    await page.reload()
    await ownership.click()
    await start.click()
    const name = page.getByLabel('Group name', { exact: true })
    await expect(name).toHaveValue('Name from Git')
    await name.fill('New group name')
    const target = page.getByLabel('Where should this change apply?')
    await expect(target).toHaveValue('prod')
    await target.selectOption('base')
    const prompt = page.getByRole('dialog', {
      name: 'Discard unsaved changes?',
    })
    for (const dismiss of [
      () => page.keyboard.press('Escape'),
      () => page.mouse.click(10, 10),
      () =>
        page
          .getByRole('button', { name: 'Close Group ownership and Git' })
          .click(),
    ]) {
      await dismiss()
      await expect(prompt).toBeVisible()
      await prompt.getByRole('button', { name: 'Keep editing' }).click()
      await expect(prompt).toBeHidden()
      await expect(name).toHaveValue('New group name')
      await expect(target).toHaveValue('base')
    }
    assert.equal(requests.length, 0)
    const submit = page.getByRole('button', { name: 'Open pull request' })
    for (const reason of [
      'The Git branch has changed.',
      'GitHub refused this proposal.',
    ]) {
      await submit.click()
      await expect(page.getByText(reason)).toBeVisible()
      await expect(name).toHaveValue('New group name')
      await expect(target).toHaveValue('base')
    }
    await submit.click()
    await proposalStarted.promise
    const drawer = page.getByRole('dialog', { name: 'Group ownership and Git' })
    const close = drawer.getByRole('button', {
      name: 'Close Group ownership and Git',
    })
    await expect(
      close,
      'a pending proposal must hold the ownership drawer open',
    ).toBeDisabled()
    await page.keyboard.press('Escape')
    await expect(drawer).toBeVisible()
    await page.mouse.click(10, 10)
    await expect(drawer).toBeVisible()
    await expect(
      drawer.getByRole('button', { name: 'Opening pull request…' }),
    ).toBeDisabled()
    assert.equal(requests.length, 3)
    finishProposal.resolve()
    await expect(
      drawer.getByRole('link', { name: 'View pull request on GitHub' }),
    ).toHaveAttribute('href', pull)
    await expect(close).toBeEnabled()
    await close.click()
    await expect(drawer).toHaveCount(0)
    await expect(
      page.getByRole('heading', { level: 1, name: group.name, exact: true }),
    ).toBeVisible()
    assert.deepEqual(
      requests,
      Array(3).fill({
        target: 'base',
        revision: draft.revision,
        spec: { name: 'New group name', rule },
      }),
    )

    await ownership.click()
    await drawer.getByRole('button', { name: 'Suspend code ownership' }).click()
    await drawer
      .getByLabel('Reason for suspension')
      .fill('Fixture ownership review')
    await drawer.getByRole('button', { name: 'Suspend code ownership' }).click()
    await suspensionStarted.promise
    await expect(close).toBeDisabled()
    await page.keyboard.press('Escape')
    await expect(drawer).toBeVisible()
    finishSuspension.resolve()
    await expect(
      drawer.getByText('Ownership suspended', { exact: true }),
    ).toBeVisible()
    await expect(close).toBeEnabled()
    assert.deepEqual(suspensions, [{ reason: 'Fixture ownership review' }])
  },
)

for (const theme of ['light', 'dark']) {
  test(
    `group actions keep Updated on screen and honour each grant at 1280px in ${theme}`,
    { timeout: 60_000 },
    async (t) => {
      const server = await createServer({
        server: { host: '127.0.0.1', port: 0, ws: false },
      })
      t.after(() => server.close())
      await server.listen()
      const origin = 'http://127.0.0.1:' + server.httpServer.address().port
      const browser = await chromium.launch(browserLaunchOptions())
      t.after(() => browser.close())
      for (const owner of [true, false]) {
        const page = await browser.newPage({
          serviceWorkers: 'block',
          viewport: { width: 1280, height: 800 },
          colorScheme: theme,
        })
        await page.clock.setFixedTime(new Date('2026-12-03T10:00:00Z'))
        await page
          .context()
          .grantPermissions(['clipboard-read', 'clipboard-write'], { origin })
        const older = {
          ...group,
          id: zebraId,
          name: 'Alpine laboratory and loan equipment',
          description: 'Devices available to staff in the laboratory',
          updatedAt: '2026-11-27T10:00:00Z',
        }
        await page.route('**/*', (route) => {
          const request = route.request()
          const url = new URL(request.url())
          if (url.origin !== origin || request.method() !== 'GET')
            return route.abort()
          if (!url.pathname.startsWith('/api/')) return route.continue()
          if (url.pathname === '/api/v1/session')
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: owner ? actorId : unknownId,
                displayName: 'Fixture operator',
                role: owner ? 'owner' : 'auditor',
                ownerAuthority: owner,
                capabilities: owner
                  ? [
                      'device-groups.read',
                      'device-groups.manage',
                      'fleet.read',
                      'diagnostics.manage',
                    ]
                  : ['device-groups.read'],
                scope: 'general',
                idleExpiresAt: '2099-12-10T12:00:00Z',
                absoluteExpiresAt: '2099-12-10T12:00:00Z',
              },
            })
          if (url.pathname === '/api/v1/device-groups')
            return route.fulfill({
              json: { items: [older, group], nextCursor: null },
            })
          if (url.pathname === '/api/v1/mdm/builder/library')
            return route.fulfill({
              json: { status: 'empty', readAt: saved, items: [] },
            })
          return route.fulfill({ status: 404, json: {} })
        })
        const table = page.getByRole('table', { name: 'Saved device groups' })
        const rows = table.locator('tbody tr')
        const row = rows.filter({ hasText: group.name })
        const updated = table.getByRole('columnheader', {
          name: 'Updated',
          exact: true,
        })
        const trigger = row.getByRole('button', {
          name: group.name + ' actions',
          exact: true,
        })
        await page.goto(origin + '/devices/groups')
        await expect(rows).toHaveCount(2)
        await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
        await page.evaluate(() => document.fonts.ready)
        const overflow = await table.evaluate(
          (node) =>
            node.parentElement.scrollWidth - node.parentElement.clientWidth,
        )
        t.diagnostic(
          `group table overflow ${theme} owner=${owner}: ${overflow}px`,
        )
        expect.soft(overflow).toBe(0)
        await expect
          .soft(updated)
          .toBeInViewport({ ratio: 0.999, timeout: 900 })
        await expect
          .soft(row.locator('time'))
          .toBeInViewport({ ratio: 0.999, timeout: 900 })
        await expect(rows.first()).toContainText(older.name)
        await sortBy(table, 'Updated', 'descending')
        await expect(rows.first()).toContainText(group.name)
        await expect(
          row.getByRole('button', { name: /Revise group/ }),
        ).toHaveCount(owner ? 1 : 0)
        await expect(trigger).toBeInViewport({ ratio: 0.999, timeout: 1500 })
        await trigger.focus()
        await page.keyboard.press('Enter')
        const menu = page.getByRole('menu')
        await expect(menu).toBeVisible()
        const item = (name) => menu.getByRole('menuitem', { name, exact: true })
        if (owner) {
          await expect(item('View devices')).toHaveAttribute(
            'href',
            '/devices?groupId=' + groupId,
          )
          await expect(item('Diagnostics')).toHaveAttribute(
            'href',
            '/settings/diagnostics?scope=group&target=' + groupId,
          )
        } else {
          await expect(item('View devices')).toHaveCount(0)
          await expect(item('Diagnostics')).toHaveCount(0)
        }
        await page.keyboard.press('Escape')
        await expect(trigger).toBeFocused()
        await trigger.click()
        await page.evaluate(() => navigator.clipboard.writeText('before'))
        await item('Copy group ID').click()
        await expect
          .poll(() => page.evaluate(() => navigator.clipboard.readText()))
          .toBe(groupId)
        await expect(
          row.getByRole('status').filter({ hasText: 'group ID copied' }),
        ).toHaveCount(1)
      }
    },
  )
}
