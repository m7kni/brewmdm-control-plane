import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { SignedIn } = await server.ssrLoadModule(
  '/src/features/enrol/EnrolPage.tsx',
)
const { EnrolmentLinkPage } = await server.ssrLoadModule(
  '/src/features/enrol/EnrolmentLinkPage.tsx',
)
const { enrolmentPollMs, pollWhileVisible } = await server.ssrLoadModule(
  '/src/features/enrol/status-poll.ts',
)

const signedIn = {
  open: true,
  organisation: {},
  signedIn: true,
  expiresAt: '2026-12-01T10:00:00Z',
  profile: { offered: true, issued: false },
  agent: { offered: true, issued: false },
  agentVersion: '1.0.0',
}
const nothing = () => {}
const render = (page) =>
  renderToStaticMarkup(
    createElement(SignedIn, {
      page: { ...signedIn, ...page },
      busy: false,
      onDownload: nothing,
      onCheckStatus: nothing,
      onSignOut: nothing,
    }),
  )

test('the steps are numbered and say where the Mac has got to', async () => {
  const fresh = render({})
  assert.match(fresh, /Step 1 of 2: Manage this Mac/u)
  assert.match(fresh, /Step 2 of 2: Install the agent/u)
  assert.match(fresh, /Copy command/u)
  const limits = JSON.parse(
    await readFile(
      new URL(
        '../../../../internal/mdm/enrolmentlife/profile-limits.v1.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  assert.ok(
    fresh.includes(
      `expires ${limits.profileLifetimeSeconds / 60} minutes after you download it`,
    ),
  )
  assert.doesNotMatch(fresh, /Waiting for this Mac|Confirmed|Expired/u)

  const issued = { offered: true, issued: true }
  const pending = render({ profile: issued })
  assert.match(pending, /Waiting for this Mac/u)
  assert.match(pending, /Check enrolment status/u)

  const confirmed = render({ profile: issued, profileEnrolled: true })
  assert.match(confirmed, /Confirmed/u)
  assert.doesNotMatch(confirmed, /Waiting for this Mac|Check enrolment/u)

  const expired = render({ profile: issued, profileExpired: true })
  assert.match(expired, /Expired/u)
  assert.doesNotMatch(expired, /Waiting for this Mac|Check enrolment/u)

  const agentOnly = render({ profile: { offered: false, issued: false } })
  assert.match(agentOnly, /<h2>Install the agent<\/h2>/u)
})

test('the invitation sign-in link is styled as a button', () => {
  const page = renderToStaticMarkup(
    createElement(EnrolmentLinkPage, {
      visit: { token: 'A'.repeat(43), outcome: 'sign-in' },
    }),
  )
  const link = page.match(/<a\b[^>]*>Sign in<\/a>/u)?.[0]
  assert.match(link ?? '', /data-slot="button"/u)
  assert.match(link ?? '', /class="[^"]+"/u)
})

test('status reads wait while the tab is hidden and stop when told', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  let listener = null
  const view = {
    visibilityState: 'visible',
    addEventListener: (_type, added) => {
      listener = added
    },
    removeEventListener: () => {
      listener = null
    },
  }
  let reads = 0
  const settle = () => new Promise((resolve) => setImmediate(resolve))
  const stop = pollWhileVisible(async () => {
    reads += 1
    if (reads === 1) throw new Error('unavailable')
  }, view)

  t.mock.timers.tick(enrolmentPollMs)
  await settle()
  assert.equal(reads, 1)
  t.mock.timers.tick(enrolmentPollMs)
  await settle()
  assert.equal(reads, 2, 'a failed read is tried again')

  view.visibilityState = 'hidden'
  listener()
  t.mock.timers.tick(enrolmentPollMs * 3)
  await settle()
  assert.equal(reads, 2)

  view.visibilityState = 'visible'
  listener()
  await settle()
  assert.equal(reads, 3, 'a shown tab reads at once')

  stop()
  t.mock.timers.tick(enrolmentPollMs * 3)
  await settle()
  assert.equal(reads, 3)
  assert.equal(listener, null)
})
