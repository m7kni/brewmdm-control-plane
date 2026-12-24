import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const delivery = await server.ssrLoadModule(
  '/src/features/mdm-package-delivery/homebrew-sequence-delivery.ts',
)
const { FreshMacDeliveryView } = await server.ssrLoadModule(
  '/src/features/mdm-package-delivery/FreshMacDeliverySection.tsx',
)
const { OwnerApiError } = await server.ssrLoadModule('/src/admin-api.ts')
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

const enrolmentId = '22222222-2222-4222-8222-222222222222'
const digest = 'ab'.repeat(32)
const zeroDigest = '00'.repeat(32)

test('pinned Homebrew and fresh-Mac package parsers construct exact whole-file verified delivery requests', () => {
  const brewPin = delivery.parseHomebrewInstallerPin(
    `7.0.21 ${digest} 159396279`,
  )
  assert.deepEqual(brewPin, {
    version: '7.0.21',
    sha256: digest,
    size: 159396279,
    url: 'https://github.com/Homebrew/brew/releases/download/7.0.21/Homebrew.pkg',
  })
  assert.deepEqual(delivery.homebrewDeliveryRequest(enrolmentId, brewPin), {
    enrolmentId,
    packageUrl:
      'https://github.com/Homebrew/brew/releases/download/7.0.21/Homebrew.pkg',
    sha256: digest,
    size: 159396279,
    chunkSize: 159396279,
    chunkSHA256s: [digest],
    bundleIdentifier: 'sh.brew.homebrew',
    expectedVersion: '7.0.21',
  })

  for (const invalid of [
    '',
    `7.0.21 ${zeroDigest} 1`,
    `7.0.21 ${digest} 0`,
    `7.0.21 ${digest} 2147483648`,
    `v7.0.21 ${digest} 1`,
  ]) {
    assert.equal(delivery.parseHomebrewInstallerPin(invalid), null, invalid)
  }

  const prepPin = delivery.parseFreshMacPackagePin(
    `app.brewmdm.agent.production.homebrew-preparation 1.2.3 ${digest} 1024 https://packages.example.test/prep-1.2.3.pkg`,
    true,
  )
  assert.deepEqual(prepPin, {
    bundleIdentifier: 'app.brewmdm.agent.production.homebrew-preparation',
    expectedVersion: '1.2.3',
    sha256: digest,
    size: 1024,
    packageUrl: 'https://packages.example.test/prep-1.2.3.pkg',
  })
  assert.deepEqual(
    delivery.freshMacPackageDeliveryRequest(enrolmentId, prepPin),
    {
      enrolmentId,
      packageUrl: 'https://packages.example.test/prep-1.2.3.pkg',
      sha256: digest,
      size: 1024,
      chunkSize: 1024,
      chunkSHA256s: [digest],
      bundleIdentifier: 'app.brewmdm.agent.production.homebrew-preparation',
      expectedVersion: '1.2.3',
    },
  )

  const agentPin = delivery.parseFreshMacPackagePin(
    `app.brewmdm.agent.production 2.4.0 ${digest} 4096 https://packages.example.test/agent-2.4.0.pkg`,
    false,
  )
  assert.equal(agentPin?.bundleIdentifier, 'app.brewmdm.agent.production')

  assert.equal(
    delivery.parseFreshMacPackagePin(
      `app.brewmdm.agent.production 1.2.3 ${digest} 1024 https://packages.example.test/prep.pkg`,
      true,
    ),
    null,
  )
  assert.equal(
    delivery.parseFreshMacPackagePin(
      `sh.brew.homebrew 7.0.21 ${digest} 1024 https://packages.example.test/brew.pkg`,
      false,
    ),
    null,
  )
  assert.equal(
    delivery.parseFreshMacPackagePin(
      `app.brewmdm.agent.production.homebrew-preparation 1.2.3 ${digest} 1024 https://packages.example.test`,
      true,
    ),
    null,
  )
  assert.equal(
    delivery.parseFreshMacPackagePin(
      `app.brewmdm.agent.production.homebrew-preparation 1.2.3 ${digest} 1024 https://packages.example.test/prep.pkg?token=1`,
      true,
    ),
    null,
  )
})

test('agent delivery notices and refusals distinguish held, declared, conflict and retryable states', () => {
  assert.match(
    delivery.agentDeliveryReceiptNotice({ state: 'held' }),
    /held.*step before it installed/u,
  )
  assert.match(
    delivery.agentDeliveryReceiptNotice({ state: 'declared' }),
    /declaration published/u,
  )
  assert.match(
    delivery.agentDeliveryReceiptNotice({ state: 'pending' }),
    /command route/u,
  )

  const conflict = (step) =>
    delivery.agentDeliveryRefusal(
      new OwnerApiError(409, ConsoleAPIError.fromHTTPStatus(409)),
      step,
    )
  assert.equal(conflict('homebrew').retry, false)
  assert.match(conflict('homebrew').text, /approved release in Settings/u)
  assert.match(conflict('homebrew').text, /preparation package/u)
  assert.equal(conflict('agent').retry, false)
  assert.match(conflict('agent').text, /declarative management is not enabled/u)

  const unavailable = delivery.agentDeliveryRefusal(
    new OwnerApiError(503, ConsoleAPIError.fromHTTPStatus(503)),
    'homebrew',
  )
  assert.equal(unavailable.retry, true)
  assert.match(unavailable.text, /supervision or declarative package support/u)
})

function renderView(pinsState) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(FreshMacDeliveryView, {
        enrolmentId,
        busy: false,
        pinsState,
        onRetry: () => {},
        onReview: () => {
          throw new Error('Rendering must not submit')
        },
      }),
    ),
  )
}

test('FreshMacDeliveryView renders Settings links when unset, review buttons when pinned, and manual fallback when restricted', () => {
  const unset = renderView({
    kind: 'ready',
    pins: { channel: 'latest', preparation: null, homebrew: null, agent: null },
  })
  assert.match(
    unset,
    /href="\/settings\/features#setting-mdm\.freshMac\.preparationPackage"/u,
  )
  assert.match(
    unset,
    /href="\/settings\/features#setting-mdm\.homebrewInstaller\.pin"/u,
  )
  assert.match(
    unset,
    /href="\/settings\/features#setting-mdm\.freshMac\.agentPackage"/u,
  )
  assert.match(
    unset,
    /href="\/settings\/features#setting-mdm\.freshMac\.releaseChannel"/u,
  )
  assert.doesNotMatch(unset, /Review Homebrew delivery/u)

  const pinned = renderView({
    kind: 'ready',
    pins: {
      channel: 'latest -1',
      preparation: {
        bundleIdentifier: 'app.brewmdm.agent.production.homebrew-preparation',
        expectedVersion: '1.2.3',
        sha256: digest,
        size: 1024,
        packageUrl: 'https://packages.example.test/prep-1.2.3.pkg',
      },
      homebrew: {
        version: '7.0.21',
        sha256: digest,
        size: 159396279,
        url: 'https://github.com/Homebrew/brew/releases/download/7.0.21/Homebrew.pkg',
      },
      agent: {
        bundleIdentifier: 'app.brewmdm.agent.production',
        expectedVersion: '2.4.0',
        sha256: digest,
        size: 4096,
        packageUrl: 'https://packages.example.test/agent-2.4.0.pkg',
      },
    },
  })
  for (const expected of [
    'Review preparation delivery',
    'Review Homebrew delivery',
    'Review agent delivery',
    'https://github.com/Homebrew/brew/releases/download/7.0.21/Homebrew.pkg',
    'automatically at enrolment',
  ])
    assert.ok(pinned.includes(expected), expected)

  const restricted = renderView({ kind: 'restricted' })
  assert.match(restricted, /governance\.read/u)
  assert.match(
    restricted,
    /aria-label="Deliver a preparation, Homebrew or agent package"/u,
  )
  assert.doesNotMatch(restricted, /Loading approved fresh-Mac packages/u)

  for (const kind of ['failed', 'stale']) {
    const unavailable = renderView({ kind })
    assert.match(unavailable, /Retry settings/u)
    assert.doesNotMatch(unavailable, /Review Homebrew delivery/u)
  }
})
