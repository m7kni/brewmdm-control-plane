import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer, preview } from 'vite'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import detail from '../../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json' with { type: 'json' }
import activationLock from '../../../../internal/httpapi/testdata/mdm-enrolment-read/activation-lock.json' with { type: 'json' }

const { enrolmentId } = detail.enrolment
const enrolmentPath = `/api/v1/mdm/enrolments/${enrolmentId}`
const activationPath = `${enrolmentPath}/activation-lock`
const channel = 'SYNTHETIC-MAC-CHANNEL-0001'
const fileVaultReveal = `/api/v1/mdm/filevault/devices/${channel}/recovery-key/reveal`
const activationReveal = `${activationPath}/bypass-code/reveal`
const key = 'TEST-FIXT-URE0-0000-0000-0001'
const code = 'SYNTHETIC-BYPASS-CODE'
const reasonCode = 'device_recovery'
const csrf = 'enrolment-reveal-fixture'
const ownerId = '33333333-3333-4333-8333-333333333333'
const approvalPath = `${enrolmentPath}/filevault/reveal-approval`
const credentialId = '44444444-4444-4444-8444-444444444444'
const otherCredentialId = '55555555-5555-4555-8555-555555555555'
const reviewId = '66666666-6666-4666-8666-666666666666'
const approvalId = '77777777-7777-4777-8777-777777777777'

// Test SPA already builds the console and installs Chromium. Serve that bundle
// on a private loopback port; every API answer is supplied by this test.
test(
  'enrolment reveal controls use the shared window only',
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
        viewport: { width: 1440, height: 1000 },
      })
      const page = await context.newPage()
      page.setDefaultTimeout(10_000)
      const soon = () => new Date(Date.now() + 5 * 60_000).toISOString()
      const calls = []
      let elevationReads = 0
      let canReveal = true
      let hasEscrow = true
      const observedAt = '2026-10-21T09:00:00.000Z'
      let macObservation = {
        state: 'locked',
        source: 'apple-business',
        observedAt,
      }
      await context.route('**/*', async (route) => {
        const request = route.request()
        const { origin: target, pathname: path } = new URL(request.url())
        if (target !== origin) return route.abort('blockedbyclient')
        if (request.method() === 'GET') {
          if (!path.startsWith('/api/')) return route.continue()
          if (path === '/api/v1/session') {
            const expiresAt = soon()
            return route.fulfill({
              headers: {
                'Set-Cookie': `__Host-brewmdm-csrf=${csrf}; Path=/; Secure; SameSite=Strict`,
              },
              json: {
                authenticated: true,
                userId: '33333333-3333-4333-8333-333333333333',
                displayName: 'Fixture operator',
                role: canReveal ? 'admin' : 'auditor',
                ownerAuthority: false,
                capabilities: canReveal
                  ? ['fleet.read', 'device-secrets.reveal']
                  : ['fleet.read'],
                scope: 'general',
                idleExpiresAt: expiresAt,
                absoluteExpiresAt: expiresAt,
              },
            })
          }
          if (path === '/api/v1/session/step-up') {
            elevationReads++
            return route.fulfill({
              json: {
                method: 'identity-provider',
                elevatedUntil: soon(),
                windowSeconds: 300,
              },
            })
          }
          if (path === enrolmentPath)
            return route.fulfill({
              json: {
                ...detail,
                enrolment: {
                  ...detail.enrolment,
                  platform: 'macos',
                  modelFamily: 'Mac',
                },
                installedApplications: null,
                ...(hasEscrow
                  ? { fileVaultReveal: { deviceChannelId: channel } }
                  : {}),
              },
            })
          if (path === activationPath)
            return route.fulfill({
              json: {
                ...activationLock,
                platform: 'macos',
                custody: hasEscrow ? 'escrowed' : 'not-watched',
                escrowedAt: hasEscrow ? activationLock.escrowedAt : null,
                escrowCurrent: false,
                activationLockEnabled: null,
                activationLockObservedAt: null,
                macObservation,
              },
            })
        } else {
          calls.push({
            method: request.method(),
            path,
            body: request.postData(),
            idempotencyKey: request.headers()['idempotency-key'] ?? null,
          })
          if (request.method() === 'POST' && path === fileVaultReveal)
            return route.fulfill({
              json: {
                deviceChannelId: channel,
                recoveryKey: key,
                prkGeneration: 1,
                escrowedAt: activationLock.escrowedAt,
                state: 'escrowed_verified',
                previousRecoveryKey: null,
                previousGeneration: null,
              },
            })
          if (request.method() === 'POST' && path === activationReveal)
            return route.fulfill({
              json: {
                enrolmentId,
                bypassCode: code,
                escrowedAt: activationLock.escrowedAt,
                escrowCurrent: false,
              },
            })
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })

      async function openConfiguration() {
        await page.goto(
          `${origin}/devices/enrolments/${enrolmentId}?tab=overview`,
        )
        // The shell legitimately reads the shared window. Wait for its result
        // before opening the panels so extra reads belong to the tested flow.
        await expect(page.getByTestId('elevated-mode')).toBeVisible()
        const shellReads = elevationReads
        await page
          .getByRole('navigation', { name: 'Device record tabs' })
          .getByRole('link', { name: 'Configuration', exact: true })
          .click()
        await page
          .getByRole('link', { name: 'Locks and recovery', exact: true })
          .click()
        await expect(
          page.getByRole('button', { name: 'Refresh Activation Lock state' }),
        ).toBeVisible()
        return shellReads
      }

      const fileVaultButton = page.getByRole('button', {
        name: 'Reveal recovery key',
      })
      const activationButton = page.getByRole('button', {
        name: 'Reveal bypass code',
      })

      // Exercise the routed panels in a real organisation session, first
      // without the capability, then without either escrow admission signal.
      canReveal = false
      await openConfiguration()
      await expect(fileVaultButton).toHaveCount(0)
      await expect(activationButton).toHaveCount(0)
      const lockReport = page.getByText(/Activation Lock is on.*Apple Business/)
      await expect(lockReport.locator('time')).toHaveAttribute(
        'datetime',
        observedAt,
      )
      macObservation = { state: 'unknown', source: null, observedAt: null }
      await page
        .getByRole('button', { name: 'Refresh Activation Lock state' })
        .click()
      await expect(page.getByText(/Unknown.*no usable/i)).toBeVisible()
      await expect(lockReport).toHaveCount(0)
      canReveal = true
      hasEscrow = false
      await openConfiguration()
      await expect(
        page.getByRole('heading', { name: 'FileVault recovery key' }),
      ).toBeVisible()
      await expect(fileVaultButton).toHaveCount(0)
      await expect(activationButton).toBeDisabled()
      assert.deepEqual(calls, [], 'unavailable controls must not submit')

      hasEscrow = true
      const shellReads = await openConfiguration()
      for (const [button, name, valueId, value] of [
        [
          fileVaultButton,
          /Reveal the FileVault recovery key/,
          'filevault-recovery-key',
          key,
        ],
        [
          activationButton,
          /Reveal the Activation Lock bypass code/,
          'activation-lock-code',
          code,
        ],
      ]) {
        await button.click()
        const dialog = page.getByRole('dialog', { name })
        const reveal = dialog.getByRole('button', {
          name: 'Reveal',
          exact: true,
        })
        await expect(reveal).toBeDisabled()
        await dialog.getByLabel('Reason').selectOption(reasonCode)
        if (button === fileVaultButton) {
          await page.goBack()
          const guard = page.getByRole('dialog', {
            name: 'Discard unsaved changes?',
          })
          await expect(guard).toBeVisible()
          await guard.getByRole('button', { name: 'Keep editing' }).click()
          await expect(dialog.getByLabel('Reason')).toHaveValue(reasonCode)
          assert.deepEqual(calls, [])
        }
        await reveal.click()
        await expect(dialog.getByTestId(valueId)).toHaveText(value)
        if (button === activationButton)
          await expect(dialog.getByRole('alert')).toContainText(
            'earlier enrolment',
          )
        await dialog.getByRole('button', { name: 'Done', exact: true }).click()
        await expect(dialog).toHaveCount(0)
        await expect(page.getByTestId(valueId)).toHaveCount(0)
      }
      assert.equal(
        elevationReads,
        shellReads,
        'reveal panels must not read the shared window again',
      )
      assert.deepEqual(
        calls.map((call) => ({ ...call, body: JSON.parse(call.body) })),
        [fileVaultReveal, activationReveal].map((path) => ({
          method: 'POST',
          path,
          body: { reasonCode },
          idempotencyKey: null,
        })),
        'only one reason-only request per target, with no reveal challenge',
      )
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)

test(
  'enrolment reveal dialogs reset consistently',
  { timeout: 90_000 },
  async () => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    let pendingReveal
    let pendingLogout
    try {
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 1000 },
        reducedMotion: 'reduce',
      })
      const page = await context.newPage()
      page.setDefaultTimeout(10_000)
      const now = Date.now()
      const idleAt = now + 45_000
      const absoluteAt = new Date(now + 300_000).toISOString()
      await page.clock.install({ time: now })
      const version = {
        credentialId,
        state: 'current',
        generationCurrent: true,
        revealable: true,
        requestedAt: activationLock.escrowedAt,
        resolvedAt: activationLock.escrowedAt,
      }
      const fixturePassword = 'synthetic-dialog-value'
      const passwordResponse = {
        enrolmentId,
        credentialId,
        state: version.state,
        generationCurrent: true,
        password: fixturePassword,
      }
      const localAdminName = 'fixtureadmin'
      const targets = [
        {
          section: 'Activation Lock',
          title: /^Reveal the Activation Lock bypass code/,
          entry: /^Reveal bypass code$/,
          action: 'Reveal',
          read: activationPath,
          status: { ...activationLock, platform: 'macos' },
          post: activationReveal,
          response: {
            enrolmentId,
            bypassCode: code,
            escrowedAt: activationLock.escrowedAt,
            escrowCurrent: true,
          },
          valueId: 'activation-lock-code',
          value: code,
        },
        {
          section: 'Recovery Lock',
          title: /^Reveal the Recovery Lock password/,
          read: `${enrolmentPath}/recovery-lock`,
          status: {
            enrolmentId,
            support: 'supported',
            reason: null,
            enabled: true,
            observedAt: version.requestedAt,
            readiness: { credential: 'current', ready: true },
            credentials: [{ ...version, operation: 'set' }],
          },
          post: `${enrolmentPath}/recovery-lock/reveal`,
          response: passwordResponse,
          valueId: 'recovery-lock-password',
          value: fixturePassword,
        },
        {
          section: 'Managed administrator',
          title: /^Reveal the managed administrator password/,
          read: `${enrolmentPath}/local-admin`,
          status: {
            enrolmentId,
            account: {
              adminShortName: localAdminName,
              adminFullName: null,
              adminHidden: true,
              primaryAccount: 'standard',
            },
            currentCredentialId: credentialId,
            rotationDueAt: null,
            rotationDue: false,
            rotationBlockedReason: null,
            credentials: [{ ...version, operation: 'create' }],
          },
          post: `${enrolmentPath}/local-admin/reveal`,
          response: { ...passwordResponse, adminShortName: localAdminName },
          valueId: 'local-admin-password',
          value: fixturePassword,
        },
      ]
      const reads = new Map(targets.map(({ read, status }) => [read, status]))
      const logoutPath = '/api/v1/session/logout'
      await context.route('**/*', async (route) => {
        const request = route.request()
        const { origin: target, pathname: path } = new URL(request.url())
        if (target !== origin) return route.abort('blockedbyclient')
        if (request.method() === 'GET') {
          if (!path.startsWith('/api/')) return route.continue()
          if (path === '/api/v1/session')
            return route.fulfill({
              headers: {
                'Set-Cookie': `__Host-brewmdm-csrf=${csrf}; Path=/; Secure; SameSite=Strict`,
              },
              json: {
                authenticated: true,
                userId: ownerId,
                displayName: 'Fixture operator',
                role: 'admin',
                ownerAuthority: false,
                capabilities: ['fleet.read', 'device-secrets.reveal'],
                scope: 'general',
                idleExpiresAt: new Date(idleAt).toISOString(),
                absoluteExpiresAt: absoluteAt,
              },
            })
          if (path === '/api/v1/session/step-up')
            return route.fulfill({
              json: {
                method: 'identity-provider',
                elevatedUntil: absoluteAt,
                windowSeconds: 300,
              },
            })
          if (path === enrolmentPath)
            return route.fulfill({
              json: {
                ...detail,
                enrolment: {
                  ...detail.enrolment,
                  platform: 'macos',
                  modelFamily: 'Mac',
                },
                installedApplications: null,
              },
            })
          if (reads.has(path)) return route.fulfill({ json: reads.get(path) })
        } else if (request.method() === 'POST') {
          if (path === logoutPath) {
            await pendingLogout?.promise
            return route.fulfill({ status: 503 })
          }
          const reveal = targets.find(({ post }) => post === path)
          if (reveal !== undefined) {
            await pendingReveal?.promise
            return route.fulfill({ json: reveal.response })
          }
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })

      const openConfiguration = async () => {
        await page.clock.setSystemTime(now)
        await page.goto(
          `${origin}/devices/enrolments/${enrolmentId}?tab=overview`,
        )
        await page
          .getByRole('navigation', { name: 'Device record tabs' })
          .getByRole('link', { name: 'Configuration', exact: true })
          .click()
        await page
          .getByRole('link', { name: 'Locks and recovery', exact: true })
          .click()
      }
      const footer = page.locator('[data-slot="app-shell-sidebar-footer"]')
      const requestTo = (path) => page.waitForRequest(`${origin}${path}`)
      for (const target of targets) {
        const entry = page
          .getByRole('region', { name: target.section, exact: true })
          .getByRole('button', {
            name: target.entry ?? /^Reveal password for version/,
          })
        const dialog = page.getByRole('dialog', { name: target.title })
        const shown = page.getByTestId(target.valueId)
        const reason = dialog.getByLabel('Reason')
        const reveal = dialog.getByRole('button', {
          name: target.action ?? 'Reveal password',
          exact: true,
        })
        async function submit() {
          await entry.click()
          await expect(reason).toHaveValue('')
          await expect(shown).toHaveCount(0)
          await reason.selectOption(reasonCode)
          await reveal.click()
        }
        async function show() {
          await submit()
          await expect(shown).toHaveText(target.value)
        }

        await openConfiguration()
        await show()
        await page.clock.fastForward(
          idleAt - (await page.evaluate(() => Date.now())) + 1,
        )
        await expect(shown, 'reveal dialog reset at idle deadline').toHaveCount(
          0,
        )

        await openConfiguration()
        pendingReveal = Promise.withResolvers()
        await Promise.all([requestTo(target.post), submit()])
        await expect(dialog.getByRole('status')).toHaveText(/^Revealing/)
        await expect(
          dialog.getByRole('button', { name: /^Close / }),
        ).toBeDisabled()
        await expect(
          dialog.getByRole('button', { name: 'Cancel' }),
        ).toBeDisabled()
        await page.keyboard.press('Escape')
        await expect(page.getByRole('dialog')).toHaveCount(1)
        pendingReveal.resolve()
        pendingReveal = undefined
        await expect(shown).toHaveText(target.value)
        await dialog.getByRole('button', { name: 'Done', exact: true }).click()
        await expect(shown).toHaveCount(0)

        await show()
        await page.evaluate(() => {
          Object.defineProperty(document, 'visibilityState', {
            configurable: true,
            value: 'hidden',
          })
          document.dispatchEvent(new Event('visibilitychange'))
          Reflect.deleteProperty(document, 'visibilityState')
        })
        await expect(shown).toHaveCount(0)

        await show()
        pendingLogout = Promise.withResolvers()
        const signOut = footer.getByRole('button', {
          name: 'Sign out',
          includeHidden: true,
        })
        // Activate the actual shell control without dismissing the modal first.
        await Promise.all([
          requestTo(logoutPath),
          signOut.evaluate((button) => button.click()),
        ])
        await expect(shown).toHaveCount(0)
        pendingLogout.resolve()
        pendingLogout = undefined
        await expect(
          footer.getByText('The request could not be completed. Try again.'),
        ).toBeAttached()
        await expect(shown).toHaveCount(0)

        await openConfiguration()
        pendingReveal = Promise.withResolvers()
        await Promise.all([requestTo(target.post), submit()])
        // Advance wall time without running the expiry timer: the response
        // handler must apply the same deadline itself.
        await page.clock.setSystemTime(idleAt + 1)
        await expect(dialog).toBeVisible()
        pendingReveal.resolve()
        pendingReveal = undefined
        await expect(dialog).toHaveCount(0)
        await expect(shown).toHaveCount(0)
      }
    } finally {
      pendingReveal?.resolve()
      pendingLogout?.resolve()
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)

test('FileVault section offers agent approval beside ordinary reveal', async () => {
  // Supply the frozen locator at the feature boundary. The old wire parser
  // rejects the new field before the section can render; this comparator
  // isolates the missing offer on the real section rather than that failure.
  const server = await createServer({
    appType: 'custom',
    server: { hmr: false, middlewareMode: true },
  })
  try {
    const { FileVaultRecoveryKeySection } = await server.ssrLoadModule(
      '/src/features/mdm-enrolments/filevault-recovery-key.tsx',
    )
    const { CapabilityProvider } = await server.ssrLoadModule(
      '/src/auth/CapabilityContext.tsx',
    )
    const markup = renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: { userId: ownerId },
          capabilities: ['device-secrets.reveal'],
        },
        createElement(FileVaultRecoveryKeySection, {
          enrolmentId,
          deviceName: 'Fixture Mac',
          locator: {
            deviceChannelId: channel,
            agentRevealApprovalAvailable: true,
          },
          api: {},
        }),
      ),
    )
    assert.match(markup, />Reveal recovery key<\/button>/)
    assert.match(
      markup,
      />Approve one agent reveal<\/button>/,
      'missing approval offer in the real Mac FileVault section',
    )
  } finally {
    await server.close()
  }
})

test(
  'one-use FileVault agent approval on the Mac record',
  { timeout: 60_000 },
  async (t) => {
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
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      page.setDefaultTimeout(10_000)
      let clockOffset = 0
      await page.clock.install()
      const calls = []
      const timestamp = (offsetMs) =>
        new Date(Date.now() + clockOffset + offsetMs).toISOString()
      const expire = async () => {
        clockOffset += 31_000
        await page.clock.fastForward(31_000)
      }
      // Fixtures carry metadata only, and the only accepted write is approval.
      const credential = {
        id: credentialId,
        name: 'Fixture recovery agent',
        createdByUserId: ownerId,
        scopes: ['agent:operations', 'agent:device-secrets'],
        createdAt: timestamp(-60_000),
        expiresAt: timestamp(300_000),
        revokedAt: null,
        lastUsedAt: null,
        canRotate: true,
      }
      const ineligible = [
        { name: 'Foreign agent', createdByUserId: otherCredentialId },
        { name: 'Missing Device secrets', scopes: ['agent:operations'] },
        { name: 'Missing operations', scopes: ['agent:device-secrets'] },
        {
          name: 'Selected API token',
          scopes: undefined,
          actions: ['fleet:read'],
          scope: { kind: 'fleet' },
        },
        { name: 'Revoked agent', revokedAt: timestamp(-1) },
        { name: 'Expired agent', expiresAt: timestamp(-1) },
      ].map((change, index) => ({
        ...credential,
        id: `88888888-8888-4888-8888-88888888888${index}`,
        ...change,
      }))
      let offer = true
      let role = 'owner'
      let ownerAuthority = true
      let empty = false
      let changed = false
      let expiresAt
      const lastConfirmedAt = timestamp(-10_000)
      await context.route('**/*', async (route) => {
        const request = route.request()
        const { origin: target, pathname: path } = new URL(request.url())
        if (target !== origin) return route.abort('blockedbyclient')
        if (request.method() === 'GET') {
          if (!path.startsWith('/api/')) return route.continue()
          if (path === '/api/v1/session')
            return route.fulfill({
              headers: {
                'Set-Cookie': `__Host-brewmdm-csrf=${csrf}; Path=/; Secure; SameSite=Strict`,
              },
              json: {
                authenticated: true,
                userId: ownerId,
                displayName: 'Fixture operator',
                role,
                ownerAuthority,
                capabilities: ['fleet.read', 'device-secrets.reveal'],
                scope: 'general',
                idleExpiresAt: timestamp(300_000),
                absoluteExpiresAt: timestamp(300_000),
              },
            })
          if (path === '/api/v1/session/step-up')
            return route.fulfill({
              json: {
                method: 'identity-provider',
                elevatedUntil: timestamp(300_000),
                windowSeconds: 300,
              },
            })
          if (path === enrolmentPath)
            return route.fulfill({
              json: {
                ...detail,
                enrolment: {
                  ...detail.enrolment,
                  platform: 'macos',
                  modelFamily: 'Mac',
                },
                installedApplications: null,
                fileVaultReveal: {
                  deviceChannelId: channel,
                  ...(offer ? { agentRevealApprovalAvailable: true } : {}),
                },
              },
            })
          if (path === '/api/v1/access/api-tokens')
            return route.fulfill({
              json: {
                items: empty
                  ? ineligible
                  : [
                      ...ineligible,
                      {
                        ...credential,
                        id: otherCredentialId,
                        name: 'Other eligible agent',
                      },
                      credential,
                    ],
              },
            })
        } else {
          const body = request.postDataJSON()
          const headers = await request.allHeaders()
          calls.push({
            path,
            method: request.method(),
            body,
            csrf: headers['x-csrf-token'],
            authorization: headers.authorization,
            idempotencyKey: headers['idempotency-key'],
          })
          if (path === approvalPath && request.method() === 'POST') {
            if (body.action === 'review') {
              expiresAt = timestamp(30_000)
              return route.fulfill({
                json: {
                  reviewId,
                  credentialId,
                  credentialName: credential.name,
                  enrolmentId,
                  deviceChannelId: channel,
                  reasonCode,
                  prkGeneration: 7,
                  escrowedAt: activationLock.escrowedAt,
                  lastConfirmedAt,
                  expiresAt,
                },
              })
            }
            if (body.action === 'approve')
              return changed
                ? route.fulfill({ status: 409, json: { error: 'conflict' } })
                : route.fulfill({
                    status: 201,
                    json: { approvalId, expiresAt },
                  })
          }
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })

      const entry = page.getByRole('button', {
        name: 'Approve one agent reveal',
      })
      const dialog = page.getByRole('dialog', {
        name: 'Approve one agent reveal',
      })
      const review = dialog.getByRole('button', { name: 'Review approval' })
      const approve = dialog.getByRole('button', {
        name: 'Approve reveal',
        exact: true,
      })
      const picker = dialog.getByLabel('Agent credential')
      const reference = dialog.getByTestId('filevault-agent-approval-reference')
      const request = (body) => ({
        path: approvalPath,
        method: 'POST',
        body,
        csrf,
        authorization: undefined,
        idempotencyKey: undefined,
      })
      const reviewRequest = request({
        action: 'review',
        credentialId,
        reasonCode,
      })
      const approveRequest = request({ action: 'approve', reviewId })
      async function openConfiguration() {
        await page.goto(
          `${origin}/devices/enrolments/${enrolmentId}?tab=overview`,
        )
        await page
          .getByRole('navigation', { name: 'Device record tabs' })
          .getByRole('link', { name: 'Configuration', exact: true })
          .click()
        await page
          .getByRole('link', { name: 'Locks and recovery', exact: true })
          .click()
        await expect(
          page.getByRole('button', { name: 'Reveal recovery key' }),
        ).toBeVisible()
      }
      async function enterReview() {
        await entry.click()
        await expect(picker.locator('option')).toHaveText([
          'Choose a credential',
          'Other eligible agent',
          credential.name,
        ])
        await expect(review).toBeDisabled()
        await picker.selectOption(credentialId)
        await dialog.getByLabel('Reason').selectOption(reasonCode)
        await review.click()
        await expect(approve).toBeEnabled()
      }

      await openConfiguration()
      await expect(
        entry,
        'the mounted browser locator offers approval beside ordinary reveal',
      ).toBeVisible()
      await t.test(
        'entered review binds the selected credential and exact Mac; approval is explicit',
        async () => {
          await enterReview()
          await expect(
            dialog.getByText(credential.name, { exact: true }),
          ).toBeVisible()
          await expect(
            dialog.getByText(enrolmentId, { exact: true }),
          ).toBeVisible()
          await expect(
            dialog.getByText(credentialId, { exact: true }),
          ).toBeVisible()
          await expect(dialog.getByText('7', { exact: true })).toBeVisible()
          await expect(
            dialog.locator(`time[datetime="${lastConfirmedAt}"]`),
          ).toBeVisible()
          await expect(
            dialog.locator(`time[datetime="${expiresAt}"]`),
          ).toBeVisible()
          await expect(reference).toHaveCount(0)
          assert.deepEqual(calls, [reviewRequest])
          await approve.click()
          await expect(reference).toHaveText(approvalId)
          assert.deepEqual(calls, [reviewRequest, approveRequest])
          await expire()
          await expect(reference).toHaveCount(0)
          await expect(dialog.getByRole('alert')).toContainText('expired')
          await dialog
            .getByRole('button', { name: 'Close', exact: true })
            .last()
            .click()
        },
      )

      await t.test('empty picker never submits', async () => {
        empty = true
        await entry.click()
        await expect(
          dialog.getByText('No eligible agent credentials.'),
        ).toBeVisible()
        await expect(review).toHaveCount(0)
        assert.deepEqual(calls, [reviewRequest, approveRequest])
        await dialog
          .getByRole('button', { name: 'Close', exact: true })
          .last()
          .click()
        empty = false
      })

      await t.test(
        'expired or changed review must be opened again, with no silent retry',
        async () => {
          await enterReview()
          await expire()
          await expect(dialog.getByRole('alert')).toContainText('expired')
          await expect(approve).toHaveCount(0)
          assert.deepEqual(calls, [
            reviewRequest,
            approveRequest,
            reviewRequest,
          ])
          await dialog
            .getByRole('button', { name: 'Close', exact: true })
            .last()
            .click()
          changed = true
          await enterReview()
          await approve.click()
          await expect(dialog.getByRole('alert')).toContainText(
            'Start a new review',
          )
          await expect(approve).toHaveCount(0)
          await expect(reference).toHaveCount(0)
          assert.deepEqual(calls, [
            reviewRequest,
            approveRequest,
            reviewRequest,
            reviewRequest,
            approveRequest,
          ])
          await dialog
            .getByRole('button', { name: 'Close', exact: true })
            .last()
            .click()
        },
      )

      await t.test(
        'ordinary reveal remains reachable for an Owner or Admin without an approval offer',
        async () => {
          const callsBefore = calls.length
          offer = false
          await openConfiguration()
          await expect(entry).toHaveCount(0)
          role = 'admin'
          ownerAuthority = false
          await openConfiguration()
          await expect(entry).toHaveCount(0)
          assert.equal(calls.length, callsBefore)
        },
      )
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
