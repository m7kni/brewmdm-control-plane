import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const id = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
const importPath = '/library/configuration/import'
const assignment = (n, groupName) => ({
  assignmentId: id(n),
  groupId: id(n + 10),
  groupName,
  displayName: 'Office Wi-Fi',
  currentRevision: 4,
  ownership: null,
})

test(
  'standing group assignments link to records, recover failed reads and unassign only the confirmed group',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, hmr: false },
    })
    let browser
    try {
      await server.listen()
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage({ serviceWorkers: 'block' })
      const origin = server.resolvedUrls.local[0]
      const retracts = []
      let failMemberRead = true
      let upgraded = false
      await page.addInitScript(() => {
        document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
      })
      await page.route('**/api/v1/**', (route) => {
        const request = route.request()
        const url = new URL(request.url())
        switch (url.pathname) {
          case '/api/v1/session':
            return route.fulfill({
              json: {
                absoluteExpiresAt: '2099-01-01T02:00:00Z',
                authenticated: true,
                capabilities: [
                  'device-groups.read',
                  'fleet.read',
                  'operations.create',
                  'operations.read',
                ],
                displayName: 'Fixture operator',
                idleExpiresAt: '2099-01-01T01:00:00Z',
                ownerAuthority: false,
                role: 'operator',
                scope: 'general',
                userId: id(99),
              },
            })
          case '/api/v1/mdm/layer-assignments': {
            const groups = [
              assignment(1, 'Engineering'),
              assignment(2, 'Support'),
              assignment(3, 'Published group'),
              {
                ...assignment(4, 'Git group'),
                ownership: {
                  state: 'code-owned',
                  resourceKey: 'office-wifi',
                  sourceRevision: 'a'.repeat(40),
                  bundleDigest: 'b'.repeat(64),
                  receiptId: id(30),
                  tokenId: id(31),
                  lastApply: '2026-12-22T00:00:00Z',
                  drift: 'in-sync',
                  version: 1,
                },
              },
            ]
            const selected = url.searchParams.get('assignmentId')
            return route.fulfill({
              json: {
                items: groups
                  .filter(
                    (row) => selected === null || row.assignmentId === selected,
                  )
                  .filter(
                    (row) =>
                      !retracts.some(({ path }) =>
                        path.includes(row.assignmentId),
                      ),
                  )
                  .map((row) =>
                    upgraded
                      ? {
                          ...row,
                          profileId: id(20),
                          published: row.assignmentId === id(3),
                        }
                      : row,
                  ),
                nextCursor: null,
              },
            })
          }
          case `/api/v1/mdm/layer-assignments/${id(1)}/members`:
            return failMemberRead
              ? route.fulfill({ status: 503 })
              : route.fulfill({
                  json: {
                    assignmentId: id(1),
                    items: [
                      {
                        enrolmentId: id(21),
                        deviceName: 'Fixture Mac',
                        membership: 'member',
                        state: 'imperative_install_pending',
                        selectedRoute: 'imperative',
                        updatedAt: null,
                      },
                    ],
                    nextCursor: null,
                  },
                })
          case `/api/v1/mdm/layer-assignments/${id(1)}/revisions`:
          case `/api/v1/mdm/layer-assignments/${id(2)}/revisions`:
            retracts.push({
              path: new URL(request.url()).pathname,
              method: request.method(),
              body: request.postDataJSON(),
            })
            return route.fulfill({
              status: 202,
              json: {
                assignmentId: id(1),
                revision: 5,
                state: 'evaluation_pending',
              },
            })
          default:
            return route.fulfill({ status: 503 })
        }
      })

      await page.goto(new URL(importPath, origin).href)
      const table = page.getByRole('table', { name: 'Group assignments' })
      const engineering = table
        .getByRole('row')
        .filter({ hasText: 'Engineering' })
      await expect(engineering).toBeVisible({ timeout: 20_000 })
      await expect(
        engineering.getByRole('link', { name: 'Engineering' }),
        'the standing group name should link to its group record',
      ).toHaveAttribute('href', `/devices/groups/${id(11)}`)
      await engineering.getByRole('button', { name: /View delivery/u }).click()
      const delivery = page.getByRole('dialog', { name: /Group delivery/u })
      const retry = delivery
        .getByRole('alert')
        .getByRole('button', { name: 'Try again' })
      await expect(retry).toBeVisible()
      failMemberRead = false
      await retry.click()
      await expect(
        delivery.getByRole('link', { name: 'Fixture Mac' }),
      ).toHaveAttribute('href', `/devices/enrolments/${id(21)}`)
      await expect(
        delivery.getByRole('cell', { name: 'Current member' }),
      ).toBeVisible()
      await expect(
        delivery.getByRole('cell', { name: 'Installation pending' }),
      ).toBeVisible()

      upgraded = true
      await page.reload()
      await expect(
        engineering.getByRole('link', { name: 'Office Wi-Fi' }),
      ).toHaveAttribute('href', `/library/configuration/profile/${id(20)}`)
      for (const group of ['Published group', 'Git group']) {
        const locked = table.getByRole('row').filter({ hasText: group })
        await expect(locked).toBeVisible()
        await expect(
          locked.getByRole('button', { name: /Unassign/u }),
        ).toHaveCount(0)
      }
      await engineering.getByRole('button', { name: /Unassign/u }).click()
      const confirm = page.getByRole('dialog', { name: 'Unassign from group' })
      await expect(confirm).toContainText('Engineering')
      assert.deepEqual(retracts, [])
      await confirm
        .getByRole('button', { name: 'Confirm unassignment' })
        .click()
      await expect(engineering).toHaveCount(0)
      await expect(
        table.getByRole('row').filter({ hasText: 'Support' }),
      ).toBeVisible()
      assert.deepEqual(retracts, [
        {
          path: `/api/v1/mdm/layer-assignments/${id(1)}/revisions`,
          method: 'POST',
          body: { state: 'retracted', expectedRevision: 4 },
        },
      ])
      await page.goto(
        new URL(
          `${importPath}?assignment=${id(2)}#standing-group-assignments`,
          origin,
        ).href,
      )
      await expect(
        table.getByRole('row').filter({ hasText: 'Support' }),
      ).toBeVisible()
      await expect(
        table.getByRole('row').filter({ hasText: 'Published group' }),
      ).toHaveCount(0)
      await page
        .getByRole('link', { name: 'Show all standing group assignments' })
        .click()
      await expect(
        table.getByRole('row').filter({ hasText: 'Published group' }),
      ).toBeVisible()
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)
