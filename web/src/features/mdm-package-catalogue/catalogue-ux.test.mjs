import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createServer } from 'vite'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const {
  AssignmentWithdrawal,
  CatalogueAssignmentsSection,
  latestDeliveryText,
} = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/CatalogueAssignmentsSection.tsx',
)
const { parseAssignment, parseItemDetail } = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/package-catalogue-api.ts',
)
const {
  mutationFailure,
  matchingCatalogueItems,
  PackageCataloguePage,
  CataloguePresentationPreview,
} = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/PackageCataloguePage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
test('package storage failures distinguish capacity from refused writes', async () => {
  const { OwnerApiError } = await server.ssrLoadModule('/src/admin-api.ts')
  const { ConsoleAPIError } = await server.ssrLoadModule(
    '/src/lib/console-api-error.ts',
  )
  for (const [error, expected] of [
    ['package-store-full', /no room/],
    ['package-store-unwritable', /cannot be written/],
    ['unavailable', /admission is not available/],
  ]) {
    const failure = await ConsoleAPIError.fromHTTPResponse(
      Response.json({ error, cause: 'private-directory' }, { status: 503 }),
    )
    const text = mutationFailure(new OwnerApiError(503, failure))
    assert.match(text, expected)
    assert.doesNotMatch(text, /private-directory/)
  }
})

const fixture = async (name) =>
  JSON.parse(
    await readFile(
      new URL(
        `../../../../internal/httpapi/testdata/mdm-package-catalogue/${name}`,
        import.meta.url,
      ),
      'utf8',
    ),
  )
const { targetSummary } = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/assignment-presentation.ts',
)
const assignmentPages = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/assignment-pages.ts',
)
const [target] = (await fixture('assignment-status.json')).targets
const { latestAttempt } = target
const { items, curatedTitles } = await fixture('catalogue.json')

test('the assignment form identifies vendor-owned updates before saving', () => {
  const [item] = items
  const render = (titles) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(CatalogueAssignmentsSection, {
          api: {},
          itemId: item.id,
          itemName: item.displayName,
          targetBundleIdentifier: item.targetBundleIdentifier,
          curatedTitles: titles,
          revisions: [],
          canAssign: true,
        }),
      ),
    )

  const [title] = curatedTitles
  // Ownership is for the app bundle, even for a different signed installer.
  const alternateInstaller = {
    ...title,
    installerIdentifier: 'com.example.alternate',
  }
  const vendor = render([alternateInstaller])
  assert.match(vendor, /The vendor owns updates for this app/u)
  const submit = vendor.match(
    /<button[^>]*type="submit"[^>]*>Assign<\/button>/u,
  )
  assert.ok(submit, 'the default assignment is still offered')
  assert.doesNotMatch(submit[0], /\bdisabled=/u)
  assert.doesNotMatch(
    render([
      {
        ...title,
        releaseSource: { ...title.releaseSource, updateOwner: 'native' },
      },
    ]),
    /The vendor owns updates for this app/u,
  )
  assert.doesNotMatch(render([]), /The vendor owns updates for this app/u)
})

test('self-service preview shows the saved plain text and only the current icon', async () => {
  const raw = await fixture('item-detail.json')
  const icon =
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jcfoAAAAASUVORK5CYII='
  const render = (detail) =>
    renderToStaticMarkup(
      createElement(CataloguePresentationPreview, {
        presentation: parseItemDetail(detail, raw.item.id).presentation,
      }),
    )
  const first = render({
    ...raw,
    presentation: {
      description: 'Open <drafts>',
      category: 'Design',
      iconPNG: icon,
    },
  })
  assert.match(first, /Open &lt;drafts&gt;/u)
  assert.match(first, /Design/u)
  assert.ok(first.includes(`src="data:image/png;base64,${icon}"`))
  const revised = render({
    ...raw,
    presentation: { description: 'Review diagrams' },
  })
  assert.match(revised, /Review diagrams/u)
  assert.doesNotMatch(revised, /Design|<img/u)
  assert.doesNotMatch(render(raw), /Review diagrams|<img/u)
})

test('a delivery attempt reads as words and an acknowledgement is not an install', () => {
  const text = latestDeliveryText(latestAttempt)
  assert.match(
    text,
    /^Attempt 1 \(install\): The Mac answered\. Acknowledged, which is not installation\. Checking inventory/u,
  )
  // No wire value stands in for a sentence.
  assert.doesNotMatch(text, /not-started|not-verified|awaiting/u)
  const refused = structuredClone(latestAttempt)
  refused.delivery.acknowledgement = {
    state: 'refused',
    at: null,
    deviceStatus: 'CommandFormatError',
  }
  assert.match(
    latestDeliveryText(refused),
    /Refused by the Mac \(CommandFormatError\)/u,
  )
})

test('a parked attempt explains that the queue stopped trying to deliver', () => {
  const parked = structuredClone(latestAttempt)
  parked.outcome = 'lost'
  parked.failureReason = 'The queue stopped trying to deliver this command.'
  parked.delivery.queued.command = 'parked'
  parked.delivery.acknowledgement = {
    state: 'awaiting',
    at: null,
    deviceStatus: 'NotNow',
  }
  parked.delivery.verification.state = 'not-started'
  assert.match(latestDeliveryText(parked), /queue stopped trying to deliver/u)
})

test('an assignment that Git owns cannot be withdrawn here until an Owner suspends that', () => {
  const id = '11111111-1111-4111-8111-111111111111'
  const show = (ownership) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: [],
        },
        createElement(AssignmentWithdrawal, {
          assignment: parseAssignment({
            id,
            itemId: id,
            targetKind: 'group',
            targetId: id,
            versionPolicy: 'follow-approved',
            revisionId: null,
            mode: 'required',
            releaseDelayDays: 0,
            deadlineDays: 0,
            createdAt: '2026-01-01T12:00:00Z',
            createdByUserId: id,
            withdrawnAt: null,
            withdrawnByUserId: null,
            ...(ownership === undefined ? {} : { ownership }),
          }),
          target: 'group Office',
          canAssign: true,
          busy: false,
          onWithdraw: () => {},
          onSuspended: async () => {},
        }),
      ),
    )
  const ownership = {
    state: 'code-owned',
    resourceKey: 'office-editor',
    sourceRevision: 'a'.repeat(40),
    bundleDigest: 'b'.repeat(64),
    receiptId: id,
    tokenId: id,
    lastApply: '2026-01-01T12:00:00Z',
    drift: 'in-sync',
    version: 1,
  }
  const owned = show(ownership)
  assert.match(owned, /Managed in code\./u)
  assert.match(owned, /review a fresh plan before applying changes/u)
  assert.match(owned, /Suspend code ownership/u)
  assert.doesNotMatch(owned, /Withdraw/u)
  assert.match(
    show({ ...ownership, state: 'suspended', drift: 'suspended' }),
    /Withdraw/u,
  )
  assert.match(show(undefined), /Withdraw/u)
  assert.throws(() => show({ ...ownership, version: 0 }))
})

test('Retry failed includes only retryable Macs covered by the assignment, across pages', async () => {
  const assignment = target.assignmentIds[0]
  const delivery = target.latestAttempt.delivery.id
  const anotherDelivery = '00000000-0000-4000-8000-000000000099'
  const retryable = { ...target, retryable: true }
  const later = structuredClone(retryable)
  later.latestAttempt.delivery.id = anotherDelivery
  const seen = []
  const api = {
    async readStatus(_item, after) {
      return after === undefined
        ? {
            nextAfter: target.enrolmentId,
            targets: [
              retryable,
              { ...retryable, assignmentIds: [] },
              { ...retryable, retryable: false },
            ],
          }
        : { nextAfter: null, targets: [later] }
    },
    async retryDeliveries(item, ids, scope) {
      seen.push({ item, ids, scope })
      return ids.length
    },
  }
  assert.equal(
    await assignmentPages.retryCatalogueAssignment(api, 'item', assignment),
    2,
  )
  assert.deepEqual(seen, [
    { item: 'item', ids: [delivery], scope: assignment },
    { item: 'item', ids: [anotherDelivery], scope: assignment },
  ])
})

test('the assignment distinguishes a sent command from a queued command', () => {
  const pending = structuredClone(target)
  pending.state = 'queued'
  pending.latestAttempt.delivery.acknowledgement = {
    state: 'awaiting',
    at: null,
    deviceStatus: null,
  }
  pending.latestAttempt.delivery.queued.command = 'queued'
  assert.match(targetSummary(pending), /queued/i)
  pending.latestAttempt.delivery.queued.command = 'sent'
  assert.match(targetSummary(pending), /sent/i)
  assert.doesNotMatch(targetSummary(pending), /queued|verified/i)
})

test('an accepted install that no app list shows names the likely cause', () => {
  const shown = (change) => {
    const attempt = structuredClone(target.latestAttempt)
    Object.assign(attempt, { outcome: 'not-verified', failureReason: null })
    Object.assign(attempt.delivery.verification, {
      state: 'not-verified',
      attempts: 3,
      observedVersion: null,
      observedAt: target.observation.observedAt,
      ...change,
    })
    return latestDeliveryText(attempt)
  }
  const cause = /Spotlight.*mdutil -i on \/System\/Volumes\/Data on the Mac\.$/u
  assert.match(shown({}), cause)
  assert.match(
    shown({}),
    /\/Applications.*Spotlight.*mdutil -s \/System\/Volumes\/Data.*mdutil -i on/u,
  )
  assert.match(shown({ state: 'checking' }), cause)
  // Too early to say, a Mac that gave no app list, and one that has the app.
  for (const change of [
    { state: 'checking', attempts: 1 },
    { observedAt: null },
    { observedVersion: '1.2.2' },
  ])
    assert.doesNotMatch(shown(change), /Spotlight/u)
})

test('a delivery match on another version field does not confirm a catalogue update', () => {
  const mismatch = structuredClone(target)
  // Enterprise verification accepts either version field. The assignment
  // read can still observe the old version in its selected field.
  mismatch.state = 'retry-pending'
  mismatch.observation.state = 'reported'
  mismatch.observation.version = '1.2.2'
  mismatch.latestAttempt.reason = 'update'
  mismatch.latestAttempt.outcome = 'verified'
  mismatch.latestAttempt.delivery.verification.state = 'installed'
  mismatch.latestAttempt.delivery.verification.observedVersion =
    mismatch.desired.targetVersion
  mismatch.latestAttempt.delivery.verification.observedAt =
    mismatch.observation.observedAt
  mismatch.latestAttempt.delivery.verification.at =
    mismatch.observation.observedAt
  const delivery = latestDeliveryText(mismatch.latestAttempt)
  assert.match(delivery, /acknowledged/i)
  assert.doesNotMatch(delivery, /Verified:|inventory lists/i)
  assert.match(targetSummary(mismatch), /retry/i)

  mismatch.observation.version = mismatch.desired.targetVersion
  mismatch.state = 'verified'
  mismatch.verifiedBy = 'delivery'
  assert.match(targetSummary(mismatch), /desired version was observed/i)
})

test('a signed-package search can continue in both Homebrew kinds and the apps catalogue', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      {
        initialEntries: ['/library/signed-packages?search=Studio&item=fixture'],
      },
      createElement(
        CapabilityProvider,
        {
          role: 'auditor',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(PackageCataloguePage, { api: {} }),
      ),
    ),
  )
  assert.match(markup, /href="\/software\?search=Studio"/u)
  assert.match(markup, /href="\/software\?search=Studio&amp;kind=cask"/u)
  assert.match(markup, /href="\/library\/apps\?search=Studio"/u)
  assert.doesNotMatch(markup, /No catalogue items/u)
})

test('the catalogue search reads names and identifiers and an empty search keeps every item', () => {
  const [item] = items
  assert.deepEqual(matchingCatalogueItems(items, '  '), items)
  for (const needle of [
    item.displayName.toUpperCase(),
    item.installerIdentifier,
    item.publisherTeamId.toLowerCase(),
    item.targetBundleIdentifier,
  ])
    assert.ok(
      matchingCatalogueItems(items, needle).some(({ id }) => id === item.id),
      needle,
    )
  assert.deepEqual(matchingCatalogueItems(items, 'no such item'), [])
})

test('catalogue title sorting is opt-in and keeps equal titles in ID order', () => {
  const [item] = items
  const rows = Object.freeze([
    { ...item, id: 'zulu', displayName: 'Studio Zulu' },
    { ...item, id: 'tie-b', displayName: 'Studio Alpha' },
    { ...item, id: 'tie-a', displayName: 'Studio Alpha' },
    { ...item, id: 'archive', displayName: 'Archive' },
  ])
  const ids = (kept) => kept.map(({ id }) => id)

  assert.deepEqual(ids(matchingCatalogueItems(rows, 'studio')), [
    'zulu',
    'tie-b',
    'tie-a',
  ])
  assert.deepEqual(ids(matchingCatalogueItems(rows, '', 'ascending')), [
    'archive',
    'tie-a',
    'tie-b',
    'zulu',
  ])
  assert.deepEqual(ids(matchingCatalogueItems(rows, 'studio', 'descending')), [
    'zulu',
    'tie-a',
    'tie-b',
  ])
})

test('failed-load titles read once: the state already says "The"', async () => {
  for (const name of [
    'mdm-package-catalogue/PackageCataloguePage.tsx',
    'mdm-package-catalogue/CatalogueAssignmentsSection.tsx',
    'mdm-package-delivery/PackageDeliverySection.tsx',
  ]) {
    const source = await readFile(
      new URL(`../${name}`, import.meta.url),
      'utf8',
    )
    assert.doesNotMatch(source, /subject="(?:The |[A-Z])/u, name)
  }
})
