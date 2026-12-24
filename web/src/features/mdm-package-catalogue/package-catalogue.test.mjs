import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createServer } from 'vite'
const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const {
  createPackageCatalogueAPI,
  matchesCuratedTitle,
  versionFieldChoices,
  parseCatalogue,
  parseItemDetail,
  parseAssignmentStatus,
  parseReconcileResult,
} = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/package-catalogue-api.ts',
)
const { appendStatusPage, appendReconcilePage } = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/assignment-pages.ts',
)
const { targetSummary, assignmentStateText } = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/assignment-presentation.ts',
)
// The Go route integration test holds these fixtures to the live response's
// exact shape (assertCatalogueFixtureShape).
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
const catalogue = await fixture('catalogue.json')
const detail = await fixture('item-detail.json')
const itemId = detail.item.id
const assignmentStatus = await fixture('assignment-status.json')

test('the catalogue and item reads accept the server shape exactly', () => {
  assert.deepEqual(parseCatalogue(catalogue), catalogue)
  assert.deepEqual(parseItemDetail(detail, itemId), detail)
})

test('reviewed titles accept the closed eligibility and non-feed facts', () => {
  const [feed, archive] = catalogue.curatedTitles
  const upload = {
    ...archive,
    id: 'example-upload',
    nonFeed: { ...archive.nonFeed, intake: 'customer-upload' },
  }
  const unsupported = { ...archive, id: 'example-unsupported' }
  delete unsupported.nonFeed
  const reviewed = {
    ...catalogue,
    curatedTitles: [feed, archive, upload, unsupported],
  }
  assert.doesNotThrow(
    () => parseCatalogue(reviewed),
    'The catalogue parser must accept the reviewed title fields',
  )
  assert.deepEqual(parseCatalogue(reviewed), reviewed)
  for (const invalid of [
    { ...archive, platform: 'iOS' },
    { ...archive, eligibilitySource: 1 },
    { ...archive, nonFeed: null },
    { ...archive, nonFeed: { ...archive.nonFeed, intake: 'entitled' } },
    { ...archive, nonFeed: { ...archive.nonFeed, channel: 'beta' } },
    {
      ...archive,
      nonFeed: { ...archive.nonFeed, architectures: ['arm64', 'arm64'] },
    },
    { ...archive, nonFeed: { ...archive.nonFeed, architectures: [] } },
    { ...archive, nonFeed: { ...archive.nonFeed, architectures: ['aarch64'] } },
    { ...archive, nonFeed: { ...archive.nonFeed, updateOwner: 'native' } },
    {
      ...archive,
      nonFeed: { ...archive.nonFeed, enterpriseAlternative: true },
    },
    {
      ...archive,
      nonFeed: {
        ...archive.nonFeed,
        sourceUrl: 'https://vendor.example.test/app.pkg',
      },
    },
    { ...archive, releaseSource: feed.releaseSource },
  ]) {
    assert.throws(() =>
      parseCatalogue({ ...catalogue, curatedTitles: [invalid] }),
    )
  }
  const missing = { ...archive }
  delete missing.eligibilitySource
  assert.throws(() =>
    parseCatalogue({ ...catalogue, curatedTitles: [missing] }),
  )
})

test('signed release minimums stay with their revision and active reference', () => {
  const list = structuredClone(catalogue)
  const page = structuredClone(detail)
  const known = {
    minimumMacOS: '14.2.1',
    minimumMacOSSource: 'signed-distribution',
  }
  Object.assign(list.items[0].activeRevision, known)
  Object.assign(page.item.activeRevision, known)
  Object.assign(page.revisions[1], known)
  assert.deepEqual(parseCatalogue(list), list)
  assert.deepEqual(parseItemDetail(page, itemId), page)
})

test('signed release minimums reject incomplete pairs, invalid versions and unknown sources', () => {
  for (const mutate of [
    (v) => delete v.minimumMacOS,
    (v) => delete v.minimumMacOSSource,
    (v) => (v.minimumMacOS = '14.2'),
    (v) => (v.minimumMacOSSource = 'signed-distribution'),
    (v) =>
      Object.assign(v, { minimumMacOS: '14.2', minimumMacOSSource: 'feed' }),
    (v) => (v.extra = true),
    ...['', '14.x', '14.02', '14.2.1.', '14.2\n', 14].map(
      (minimumMacOS) => (v) =>
        Object.assign(v, {
          minimumMacOS,
          minimumMacOSSource: 'signed-distribution',
        }),
    ),
  ]) {
    const list = structuredClone(catalogue)
    const page = structuredClone(detail)
    mutate(list.items[0].activeRevision)
    mutate(page.revisions[0])
    assert.throws(() => parseCatalogue(list))
    assert.throws(() => parseItemDetail(page, itemId))
  }
})

test('a reviewed check names the title, not a URL or promotion', async () => {
  const [item] = catalogue.items
  const [title] = parseCatalogue(catalogue).curatedTitles
  assert.ok(
    matchesCuratedTitle({ ...item, displayName: 'Renamed item' }, title),
  )
  assert.ok(
    !matchesCuratedTitle(
      { ...item, targetVersionField: 'CFBundleVersion' },
      title,
    ),
  )

  const calls = []
  const api = createPackageCatalogueAPI({
    submit: async (path, body) => {
      calls.push([path, body])
      return { error: 'source-unavailable' }
    },
  })
  assert.deepEqual(await api.importCuratedRelease(item.id, title.id), {
    kind: 'source-unavailable',
  })
  assert.deepEqual(calls, [
    [
      `/api/v1/mdm/package-catalogue/items/${item.id}/revisions`,
      { curatedTitleId: title.id },
    ],
  ])
})

test('a definitions package is uploaded, approved by its exact digest and strictly read', async () => {
  const base = '/api/v1/mdm/package-catalogue/definitions'
  const admitted = {
    itemId,
    revisionId: '11111111-2222-4333-8444-777777777777',
    number: 1,
    installerIdentifier: 'com.example.definitions.pkg',
    installerVersion: '1.0',
    publisherTeamId: 'ABCDEFGHIJ',
    signerCommonName: 'Fixture',
    packageSha256: 'a'.repeat(64),
    packageSize: 100,
    admittedAt: '2026-01-02T03:04:05Z',
    admittedByUserId: '11111111-2222-4333-8444-888888888888',
    approval: null,
    current: true,
  }
  const approved = {
    ...admitted,
    approval: { at: admitted.admittedAt, byUserId: admitted.admittedByUserId },
  }
  const listed = {
    admission: {
      state: 'available',
      publisherTeams: ['ABCDEFGHIJ'],
      maxPackageBytes: 1000,
    },
    source: 'https://example.test/source/',
    files: [{ path: '/Library/run.sh', size: 8, sha256: 'b'.repeat(64) }],
    packages: [admitted],
    truncated: false,
  }
  const calls = []
  let response = listed
  const api = createPackageCatalogueAPI({
    read: async (path) => {
      calls.push([path])
      return response
    },
    upload: async (path, body, statuses) => {
      calls.push([path, body, statuses])
      return response
    },
    submit: async (path, body, statuses) => {
      calls.push([path, body, statuses])
      return response
    },
  })
  assert.deepEqual(await api.readDefinitions(), listed)
  response = admitted
  const file = new Blob(['package'])
  assert.deepEqual(await api.uploadDefinitions(file), admitted)
  // An answer that is not approved must not read as success.
  await assert.rejects(api.approveDefinitions(admitted))
  response = approved
  assert.deepEqual(await api.approveDefinitions(admitted), approved)
  response = { error: 'package-refused', reason: 'target' }
  assert.deepEqual(await api.uploadDefinitions(file), {
    kind: 'refused',
    reason: 'target',
  })
  const approval = [
    `${base}/${itemId}/revisions/${admitted.revisionId}/approval`,
    { packageSha256: admitted.packageSha256 },
    [200],
  ]
  assert.deepEqual(calls, [
    [base],
    [base, file, [200, 201, 422]],
    approval,
    approval,
    [base, file, [200, 201, 422]],
  ])
  response = { ...listed, packages: [{ ...admitted, extra: true }] }
  await assert.rejects(api.readDefinitions())
})

test('a metadata-only check preserves the attempt state without claiming verification', async () => {
  const checkedAt = '2026-01-02T03:04:05Z'
  const observations = [
    { status: 'observed', checkedAt, version: '100.1.2', reason: null },
    { status: 'observed', checkedAt, version: '100.1.3', reason: null },
    {
      status: 'failed',
      checkedAt,
      version: null,
      reason: 'source-unavailable',
    },
    { status: 'unsupported', checkedAt: null, version: null, reason: null },
  ]
  let response
  const api = createPackageCatalogueAPI({
    submit: async (path, body, statuses) => {
      assert.equal(
        path,
        `/api/v1/mdm/package-catalogue/items/${itemId}/release-check`,
      )
      assert.deepEqual(body, {})
      assert.deepEqual(statuses, [200])
      return response
    },
  })
  for (const observation of observations) {
    response = observation
    assert.deepEqual(await api.checkCuratedRelease(itemId), observation)
  }
  for (const invalid of [
    { ...observations[2], version: '100.1.3' },
    { ...observations[2], reason: 'upstream said something unsafe' },
    {
      ...observations[0],
      installerUrl: 'https://ignored.example.test/latest.pkg',
    },
    { ...observations[3], checkedAt },
  ]) {
    response = invalid
    await assert.rejects(api.checkCuratedRelease(itemId))
  }
})

test('saved release staging sends no URL and history distinguishes observation from verification', async () => {
  const base = `/api/v1/mdm/package-catalogue/items/${itemId}`
  const saved = 'https://vendor.example.test/releases/latest.pkg'
  const revision = detail.revisions[0]
  const observed = {
    id: '11111111-2222-4333-8444-555555555555',
    sourceHost: 'vendor.example.test',
    trigger: 'scheduled',
    checkedAt: '2026-01-02T03:04:05Z',
    status: 'observed',
    version: revision.targetVersion,
    reason: null,
    revisionId: null,
  }
  const staged = {
    ...observed,
    id: '11111111-2222-4333-8444-666666666666',
    trigger: 'manual',
    revisionId: revision.id,
  }
  let data = { customHost: null, checks: [] }
  const calls = []
  const api = createPackageCatalogueAPI({
    read: async (path) => {
      assert.equal(path, `${base}/release-source`)
      return data
    },
    submit: async (path, body) => {
      calls.push([path, body])
      return path === `${base}/revisions` ? revision : {}
    },
  })
  assert.deepEqual(await api.readReleaseSource(itemId), data)
  await api.setReleaseSource(itemId, saved)
  assert.deepEqual(await api.importSavedRelease(itemId), {
    kind: 'admitted',
    revision,
  })
  assert.deepEqual(calls, [
    [`${base}/release-source`, { sourceUrl: saved }],
    [`${base}/revisions`, { savedSource: true }],
  ])
  data = { customHost: 'vendor.example.test', checks: [staged, observed] }
  assert.deepEqual(await api.readReleaseSource(itemId), data)
  data = {
    ...data,
    checks: [{ ...staged, status: 'failed', reason: 'source-unavailable' }],
  }
  await assert.rejects(api.readReleaseSource(itemId))
})

test('reads refuse a changed shape or an inconsistent revision', () => {
  const cases = [
    [catalogue, (v) => (v.extra = true)],
    [catalogue, (v) => (v.admission.state = 'maybe')],
    [catalogue, (v) => (v.admission.publisherTeams = [])],
    [catalogue, (v) => (v.items[0].publisherTeamId = 'lowercase1')],
    [detail, (v) => (v.revisions[0].packageSha256 = 'A'.repeat(64))],
    [detail, (v) => (v.revisions[0].verification.revocation = 'checked')],
    // An active revision is always approved.
    [detail, (v) => (v.revisions[0].active = true)],
    [detail, (v) => (v.revisions[1].approval = null)],
    [detail, (v) => (v.revisions[0].itemId = v.promotions[0].revisionId)],
    [detail, (v) => delete v.promotionsTruncated],
  ]
  for (const [source, mutate] of cases) {
    const invalid = structuredClone(source)
    mutate(invalid)
    assert.throws(() =>
      source === catalogue
        ? parseCatalogue(invalid)
        : parseItemDetail(invalid, itemId),
    )
  }
  assert.throws(() =>
    parseItemDetail(detail, '99999999-9999-4999-8999-999999999999'),
  )
})

test('delivery route selection accepts only the item with the requested route', async () => {
  const routed = { ...detail.item, deliveryRoute: 'declaration' }
  const sent = []
  let response = routed
  const api = createPackageCatalogueAPI({
    submit: async (path, body, statuses) => {
      sent.push({ path, body, statuses })
      return response
    },
  })
  assert.deepEqual(await api.setDeliveryRoute(itemId, 'declaration'), routed)
  assert.deepEqual(sent, [
    {
      path: `/api/v1/mdm/package-catalogue/items/${itemId}/delivery-route`,
      body: { deliveryRoute: 'declaration' },
      statuses: [200],
    },
  ])
  for (const invalid of [
    { ...routed, deliveryRoute: 'command' },
    { ...routed, deliveryRoute: 'store' },
    { ...routed, deliveryRoute: undefined },
    { ...routed, id: detail.revisions[0].id },
  ]) {
    response = invalid
    await assert.rejects(api.setDeliveryRoute(itemId, 'declaration'))
  }
})

test('patcher label writes accept only the requested item and stored binding', async () => {
  const item = {
    ...detail.item,
    deliveryRoute: 'patcher',
    patcherLabel: 'signed-example',
  }
  let response = item
  const api = createPackageCatalogueAPI({ submit: async () => response })
  assert.deepEqual(await api.setPatcherLabel(itemId, 'signed-example'), item)
  for (const invalid of [
    { ...item, patcherLabel: undefined },
    { ...item, patcherLabel: 'another-title' },
    { ...item, deliveryRoute: 'command' },
    { ...item, id: detail.revisions[0].id },
  ]) {
    response = invalid
    await assert.rejects(api.setPatcherLabel(itemId, 'signed-example'))
  }
  response = { ...item, patcherLabel: null, deliveryRoute: 'command' }
  assert.deepEqual(await api.setPatcherLabel(itemId, null), response)
})

test('retirement accepts only a complete retired response for the confirmed selection', async () => {
  const retiredAt = '2026-11-27T11:00:00Z'
  const revision = detail.revisions[1]
  const retiredItem = { ...detail.item, activeRevision: null, retiredAt }
  const retiredRevision = { ...revision, active: false, retiredAt }
  const api = createPackageCatalogueAPI({ submit: async () => response })
  let response = retiredItem
  assert.deepEqual(await api.retireItem(itemId), retiredItem)
  for (const invalid of [
    { ...retiredItem, id: revision.id },
    { ...retiredItem, activeRevision: detail.item.activeRevision },
    { ...retiredItem, retiredAt: null },
    { ...retiredItem, retiredAt: 'yesterday' },
    { ...retiredItem, retiredAt: undefined },
  ]) {
    response = invalid
    await assert.rejects(api.retireItem(itemId))
  }

  response = retiredRevision
  assert.deepEqual(await api.retireRevision(itemId, revision), retiredRevision)
  for (const invalid of [
    { ...retiredRevision, itemId: revision.id },
    { ...retiredRevision, id: detail.revisions[0].id },
    { ...retiredRevision, packageSha256: detail.revisions[0].packageSha256 },
    { ...retiredRevision, active: true },
    { ...retiredRevision, retiredAt: null },
    { ...retiredRevision, signer: { ...retiredRevision.signer, extra: true } },
  ]) {
    response = invalid
    await assert.rejects(api.retireRevision(itemId, revision))
  }
})

test('mutations name the exact revision and digest and accept only their statuses', async () => {
  const calls = []
  const revision = detail.revisions[0]
  const responses = {
    upload: {
      error: 'package-refused',
      reason: 'integrity',
      cause: 'x',
      retryable: false,
      requestId: 'r',
    },
    approve: {
      ...revision,
      approval: {
        at: '2026-11-27T10:10:00Z',
        byUserId: revision.admittedByUserId,
      },
    },
    promote: {
      ...detail.item,
      activeRevision: {
        id: revision.id,
        number: revision.number,
        targetVersion: revision.targetVersion,
        packageSha256: revision.packageSha256,
        minimumMacOS: revision.minimumMacOS,
        minimumMacOSSource: revision.minimumMacOSSource,
      },
    },
  }
  const api = createPackageCatalogueAPI({
    read: async (path) => {
      calls.push(['read', path])
      return detail
    },
    readBlob: async (path) => {
      calls.push(['blob', path])
      return new Blob(['x'])
    },
    submit: async (path, body, statuses) => {
      calls.push(['submit', path, body, statuses])
      return path.endsWith('/approval') ? responses.approve : responses.promote
    },
    upload: async (path, body, statuses) => {
      calls.push(['upload', path, body.size, statuses])
      return responses.upload
    },
  })
  assert.deepEqual(await api.upload(itemId, new Blob(['pkg'])), {
    kind: 'refused',
    reason: 'integrity',
  })
  await api.approve(itemId, revision)
  await api.promote(itemId, revision)
  await api.readItem(itemId, 3)
  await api.download(itemId, revision.id)
  const base = `/api/v1/mdm/package-catalogue/items/${itemId}`
  assert.deepEqual(calls, [
    ['upload', `${base}/revisions`, 3, [200, 201, 422]],
    [
      'submit',
      `${base}/revisions/${revision.id}/approval`,
      { packageSha256: revision.packageSha256 },
      [200],
    ],
    [
      'submit',
      `${base}/promotion`,
      { revisionId: revision.id, packageSha256: revision.packageSha256 },
      [200],
    ],
    ['read', `${base}?revisionsBefore=3`],
    ['blob', `${base}/revisions/${revision.id}/package`],
  ])
  await assert.rejects(api.readItem('not-a-uuid'))
  await assert.rejects(
    createPackageCatalogueAPI({
      upload: async () => ({ error: 'package-refused', reason: 'made up' }),
    }).upload(itemId, new Blob(['pkg'])),
  )
})

test('a blocked assignment keeps the reason separate from an install attempt', () => {
  const status = structuredClone(assignmentStatus)
  const [target] = status.targets
  target.state = 'waiting-for-prerequisite'
  target.latestAttempt = null
  target.desiredAttempts = 0
  const observedAt = '2026-01-02T03:04:05Z'
  const itemId = '99999999-9999-4999-8999-999999999999'
  for (const prerequisite of [
    { reason: 'app-not-installed', itemId, observedAt },
    { reason: 'app-script-unfinished', itemId, observedAt },
    { reason: 'app-inventory-unavailable', itemId },
    { reason: 'os-inventory-unavailable', minimumOsVersion: '26.1' },
    {
      reason: 'os-below-minimum',
      minimumOsVersion: '26.1',
      observedOsVersion: '26.0',
      observedAt,
    },
  ]) {
    target.prerequisite = prerequisite
    const [parsed] = parseAssignmentStatus(status, status.itemId).targets
    assert.deepEqual(parsed.prerequisite, prerequisite)
    assert.equal(parsed.latestAttempt, null)
  }
  target.prerequisite = { reason: 'app-not-installed', itemId }
  assert.throws(() => parseAssignmentStatus(status, status.itemId))
  delete target.prerequisite
  assert.throws(() => parseAssignmentStatus(status, status.itemId))
})

test('a script step is a pass only with a reported exit code of 0', () => {
  const status = structuredClone(assignmentStatus)
  const [target] = status.targets
  const at = '2026-01-02T03:04:05Z'
  const step = {
    id: '99999999-9999-4999-8999-999999999999',
    stage: 'pre-install',
    scriptId: '88888888-8888-4888-8888-888888888888',
    scriptRevision: 3,
    state: 'passed',
    exitCode: 0,
    queuedAt: at,
    endedAt: at,
    retryable: false,
  }
  const read = (change) => {
    target.scripts = [{ ...step, ...change }]
    return parseAssignmentStatus(status, status.itemId).targets[0].scripts
  }
  assert.deepEqual(read({}), [step])
  assert.equal(read({ state: 'failed', exitCode: 1 })[0].exitCode, 1)
  assert.equal(read({ state: 'no-result', exitCode: null })[0].exitCode, null)
  for (const invalid of [
    { exitCode: 1 },
    { exitCode: null },
    { state: 'no-result' },
    { state: 'sent', exitCode: null },
    { state: 'superseded', exitCode: null },
    { stage: 'upgrade' },
  ])
    assert.throws(() => read(invalid), JSON.stringify(invalid))
})

test('attached scripts keep the approved version apart from the latest one', async () => {
  const script = {
    scriptId: '88888888-8888-4888-8888-888888888888',
    name: 'Quit the app',
    approvedRevision: 1,
    latestRevision: 2,
    state: 'changed',
  }
  const scripts = { preInstall: script, postInstall: null, uninstall: null }
  assert.deepEqual(
    parseItemDetail({ ...detail, scripts }, itemId).scripts,
    scripts,
  )
  assert.throws(() =>
    parseItemDetail(
      {
        ...detail,
        scripts: { ...scripts, preInstall: { ...script, state: 'approved' } },
      },
      itemId,
    ),
  )
  // A response that approved another version than the one named is refused.
  await assert.rejects(
    createPackageCatalogueAPI({ submit: async () => scripts }).setScripts(
      itemId,
      {
        preInstall: { scriptId: script.scriptId, revision: 2 },
        postInstall: null,
        uninstall: null,
      },
    ),
  )
})

test('app reporting accepts a current process sample without inventing inventory', () => {
  const status = structuredClone(assignmentStatus)
  const [target] = status.targets
  const at = '2026-01-01T00:00:00Z'
  const inventory = { state: 'unknown', version: null, observedAt: null }
  const observed = {
    result: 'observed',
    kind: 'pending-app',
    fact: 'running',
    sampledAt: at,
    observedAt: at,
    installedInventory: inventory,
  }
  target.appReporting = observed
  const [parsed] = parseAssignmentStatus(status, status.itemId).targets
  assert.deepEqual(parsed.appReporting, observed)
  target.appReporting = { ...observed, fact: 'attempted' }
  assert.throws(() => parseAssignmentStatus(status, status.itemId))
  target.appReporting = { ...observed, result: 'unknown' }
  assert.throws(() => parseAssignmentStatus(status, status.itemId))
  target.appReporting = { result: 'unknown', installedInventory: inventory }
  assert.deepEqual(
    parseAssignmentStatus(status, status.itemId).targets[0].appReporting,
    target.appReporting,
  )
})

test('assignment status accepts the server shape and keeps acknowledgement apart from installation', () => {
  const item = assignmentStatus.itemId
  assert.deepEqual(
    parseAssignmentStatus(assignmentStatus, item),
    assignmentStatus,
  )
  const [target] = assignmentStatus.targets
  assert.equal(target.state, 'acknowledged')
  const cases = [
    (v) => (v.extra = true),
    (v) => (v.targets[0].state = 'installed'),
    // An acknowledged Mac is never verified, whatever the payload claims.
    (v) => (v.targets[0].verifiedBy = 'delivery'),
    (v) => (v.targets[0].latestAttempt.outcome = 'verified'),
    (v) =>
      (v.targets[0].latestAttempt.delivery.acknowledgement.state = 'awaiting'),
    (v) => (v.targets[0].latestAttempt = null),
    (v) => {
      v.targets[0].state = 'verified'
      v.targets[0].verifiedBy = null
    },
    (v) => (v.targets[0].observation.version = '1.2.3'),
    (v) => (v.targets[0].state = 'ineligible'),
    (v) =>
      (v.targets[0].latestAttempt.delivery.packageUrl =
        'https://example.test/p.pkg'),
  ]
  for (const mutate of cases) {
    const invalid = structuredClone(assignmentStatus)
    mutate(invalid)
    assert.throws(() => parseAssignmentStatus(invalid, item), String(mutate))
  }
  assert.throws(() =>
    parseAssignmentStatus(
      assignmentStatus,
      '99999999-9999-4999-8999-999999999999',
    ),
  )
  const reconciled = {
    ...assignmentStatus,
    queued: 0,
    inventoryRequested: 0,
    failures: [],
  }
  assert.deepEqual(parseReconcileResult(reconciled, item), reconciled)
  const failing = {
    ...reconciled,
    failures: [
      {
        enrolmentId: assignmentStatus.targets[0].enrolmentId,
        code: 'reconcile-failed',
      },
    ],
  }
  assert.deepEqual(parseReconcileResult(failing, item), failing)
  assert.throws(() =>
    parseReconcileResult(
      {
        ...reconciled,
        failures: [{ enrolmentId: 'x', code: 'reconcile-failed' }],
      },
      item,
    ),
  )
  assert.throws(() =>
    parseReconcileResult(
      {
        ...reconciled,
        failures: [
          {
            enrolmentId: assignmentStatus.targets[0].enrolmentId,
            code: 'other',
          },
        ],
      },
      item,
    ),
  )
  assert.throws(() => parseReconcileResult({ ...reconciled, queued: -1 }, item))
})

test('status words never call an acknowledgement an installation', () => {
  const [target] = assignmentStatus.targets
  const acknowledged = targetSummary(target)
  assert.match(acknowledged, /not verified/)
  assert.doesNotMatch(acknowledged, /^Verified|installed\b(?! yet)/i)
  for (const state of ['queued', 'acknowledged', 'not-verified']) {
    assert.doesNotMatch(assignmentStateText[state], /^Verified/)
  }
  const byDelivery = targetSummary({
    ...target,
    state: 'verified',
    verifiedBy: 'delivery',
  })
  const byInventory = targetSummary({
    ...target,
    state: 'verified',
    verifiedBy: 'inventory',
  })
  assert.match(byDelivery, /^Verified.*delivery's own inventory check/)
  assert.match(byInventory, /^Verified.*Fresh inventory/)
  assert.match(
    targetSummary({
      ...target,
      state: 'ineligible',
      ineligibleReason: 'missing-issued-rights',
    }),
    /Not eligible.*did not grant app installation/,
  )
})

test('assignment calls name their item, target and policy', async () => {
  const calls = []
  const assignment = {
    id: '11111111-1111-4111-8111-111111111111',
    itemId,
    targetKind: 'group',
    targetId: '22222222-2222-4222-8222-222222222222',
    versionPolicy: 'follow-approved',
    revisionId: null,
    mode: 'required',
    releaseDelayDays: 0,
    deadlineDays: 0,
    createdAt: '2026-11-28T10:00:00Z',
    createdByUserId: detail.revisions[0].admittedByUserId,
    withdrawnAt: null,
    withdrawnByUserId: null,
  }
  const withdrawn = {
    ...assignment,
    withdrawnAt: '2026-11-28T11:00:00Z',
    withdrawnByUserId: assignment.createdByUserId,
  }
  const status = { ...assignmentStatus, itemId, targets: [] }
  const api = createPackageCatalogueAPI({
    read: async (path) => {
      calls.push(['read', path])
      return path.endsWith('/assignments')
        ? { items: [assignment], truncated: false }
        : status
    },
    readBlob: async () => new Blob(['x']),
    submit: async (path, body, statuses) => {
      calls.push(['submit', path, body, statuses])
      if (path.endsWith('/withdrawal')) return withdrawn
      if (path.endsWith('/reconciliation'))
        return { ...status, queued: 1, inventoryRequested: 0, failures: [] }
      return assignment
    },
    upload: async () => {
      throw new Error('unexpected upload')
    },
  })
  const base = `/api/v1/mdm/package-catalogue/items/${itemId}`
  await api.assign(itemId, {
    targetKind: 'group',
    targetId: assignment.targetId,
    versionPolicy: 'follow-approved',
  })
  await api.withdraw(itemId, assignment.id)
  await api.readAssignments(itemId)
  await api.readStatus(itemId, assignment.targetId)
  assert.equal((await api.reconcile(itemId)).queued, 1)
  assert.deepEqual(calls, [
    [
      'submit',
      `${base}/assignments`,
      {
        targetKind: 'group',
        targetId: assignment.targetId,
        versionPolicy: 'follow-approved',
      },
      [200, 201],
    ],
    ['submit', `${base}/assignments/${assignment.id}/withdrawal`, {}, [200]],
    ['read', `${base}/assignments`],
    ['read', `${base}/assignment-status?after=${assignment.targetId}`],
    ['submit', `${base}/reconciliation`, {}, [200]],
  ])
  // A fixed assignment names its revision; a follow-approved one may not.
  await assert.rejects(
    api.assign(itemId, {
      targetKind: 'group',
      targetId: assignment.targetId,
      versionPolicy: 'fixed',
    }),
  )
  await assert.rejects(
    api.assign(itemId, {
      targetKind: 'group',
      targetId: assignment.targetId,
      versionPolicy: 'follow-approved',
      revisionId: assignment.id,
    }),
  )
  assert.equal(calls.length, 5)
})

test('overdue policy and command dispatch do not replace app inventory', () => {
  const status = structuredClone(assignmentStatus)
  const raw = status.targets[0]
  raw.deadlineAt = '2026-11-28T12:15:00Z'
  raw.overdue = true
  raw.latestAttempt.dispatchReason = 'deadline-reached'
  const [parsed] = parseAssignmentStatus(status, status.itemId).targets
  assert.equal(parsed.state, 'acknowledged')
  assert.equal(parsed.observation.version, null)
  assert.equal(parsed.deadlineAt, raw.deadlineAt)
  assert.equal(parsed.overdue, true)
  assert.equal(parsed.latestAttempt.dispatchReason, 'deadline-reached')
  assert.equal(
    parsed.latestAttempt.dispatchedAt,
    raw.latestAttempt.dispatchedAt,
  )
  delete raw.latestAttempt.dispatchedAt
  assert.throws(() => parseAssignmentStatus(status, status.itemId))
})

test('status and reconcile pages continue from the cursor instead of restarting', () => {
  const [target] = assignmentStatus.targets
  const other = {
    ...target,
    enrolmentId: '33333333-3333-4333-8333-333333333333',
  }
  const first = {
    ...assignmentStatus,
    targets: [target],
    nextAfter: target.enrolmentId,
  }
  const second = { ...assignmentStatus, targets: [other], nextAfter: null }
  const both = appendStatusPage(first, second)
  assert.deepEqual(
    both.targets.map((t) => t.enrolmentId),
    [target.enrolmentId, other.enrolmentId],
  )
  assert.equal(both.nextAfter, null)
  // A page read again replaces its rows rather than repeating them.
  assert.equal(appendStatusPage(both, second).targets.length, 2)
  assert.deepEqual(appendStatusPage(null, first), first)

  const one = appendReconcilePage(null, {
    ...first,
    queued: 1,
    inventoryRequested: 0,
    failures: [{ enrolmentId: target.enrolmentId, code: 'reconcile-failed' }],
  })
  assert.deepEqual(one, {
    reconciled: 1,
    queued: 1,
    inventoryRequested: 0,
    failed: 1,
    nextAfter: target.enrolmentId,
  })
  const two = appendReconcilePage(one, {
    ...second,
    queued: 0,
    inventoryRequested: 1,
    failures: [],
  })
  assert.deepEqual(two, {
    reconciled: 2,
    queued: 1,
    inventoryRequested: 1,
    failed: 1,
    nextAfter: null,
  })
})

test('a vendor import posts the URL and digest and maps every outcome (issue 1606)', async () => {
  const revision = detail.revisions[0]
  const source = 'https://vendor.example.test/downloads/1.2.3/Example-1.2.3.pkg'
  const digest = 'a'.repeat(64)
  const answers = [
    { ...revision, sourceUrl: source },
    {
      error: 'source-unavailable',
      cause: 'x',
      retryable: false,
      requestId: 'r',
    },
    {
      error: 'package-refused',
      reason: 'declared-digest',
      cause: 'x',
      retryable: false,
      requestId: 'r',
    },
  ]
  const calls = []
  const api = createPackageCatalogueAPI({
    read: async () => detail,
    readBlob: async () => new Blob(['x']),
    submit: async (path, body, statuses) => {
      calls.push([path, body, statuses])
      return answers.shift()
    },
    upload: async () => assert.fail('an import never uploads'),
  })
  const admitted = await api.importFromURL(itemId, source, digest)
  assert.equal(admitted.kind, 'admitted')
  assert.equal(admitted.revision.sourceUrl, source)
  assert.deepEqual(await api.importFromURL(itemId, source), {
    kind: 'source-unavailable',
  })
  assert.deepEqual(await api.importFromURL(itemId, source), {
    kind: 'refused',
    reason: 'declared-digest',
  })
  const path = `/api/v1/mdm/package-catalogue/items/${itemId}/revisions`
  assert.deepEqual(calls, [
    [path, { sourceUrl: source, packageSha256: digest }, [200, 201, 422]],
    [path, { sourceUrl: source }, [200, 201, 422]],
    [path, { sourceUrl: source }, [200, 201, 422]],
  ])
  // A URL that is not plain HTTPS, or a malformed digest, is never sent.
  for (const [url, sha] of [
    ['http://vendor.example.test/1.2.3/Example.pkg', undefined],
    ['https://vendor.example.test/1.2.3/Example.pkg?token=1', undefined],
    ['https://user:pw@vendor.example.test/1.2.3/Example.pkg', undefined],
    ['https://vendor.example.test/', undefined],
    [source, 'A'.repeat(64)],
  ])
    await assert.rejects(api.importFromURL(itemId, url, sha))
  assert.equal(calls.length, 3)
})

test('a revision carries its vendor URL or none, and waiting for hosted delivery is said plainly', () => {
  const withSource = structuredClone(detail)
  withSource.revisions[0].sourceUrl =
    'https://vendor.example.test/downloads/1.2.3/Example-1.2.3.pkg'
  assert.equal(
    parseItemDetail(withSource, itemId).revisions[0].sourceUrl,
    withSource.revisions[0].sourceUrl,
  )
  for (const bad of [
    'http://vendor.example.test/1.2.3/x.pkg',
    'https://vendor.example.test/1.2.3/x.pkg#f',
    42,
  ]) {
    const invalid = structuredClone(detail)
    invalid.revisions[0].sourceUrl = bad
    assert.throws(() => parseItemDetail(invalid, itemId))
  }
  const missing = structuredClone(detail)
  delete missing.revisions[0].sourceUrl
  assert.throws(() => parseItemDetail(missing, itemId))
  const waiting = structuredClone(assignmentStatus)
  waiting.targets[0] = {
    ...waiting.targets[0],
    state: 'awaiting-hosted-delivery',
    latestAttempt: null,
    verifiedBy: null,
    ineligibleReason: null,
  }
  const status = parseAssignmentStatus(waiting, waiting.itemId)
  assert.equal(status.targets[0].state, 'awaiting-hosted-delivery')
  assert.match(targetSummary(status.targets[0]), /^Waiting for hosted delivery/)
  assert.ok(
    assignmentStateText['awaiting-hosted-delivery'].includes(
      'Nothing is queued',
    ),
  )
})

test('a process hold and an early send are separate from version evidence', () => {
  const status = structuredClone(assignmentStatus)
  const raw = status.targets[0]
  raw.state = 'waiting-for-app-to-close'
  const [held] = parseAssignmentStatus(status, status.itemId).targets
  assert.match(assignmentStateText[held.state], /Waiting for the app to close/)
  raw.state = 'acknowledged'
  raw.latestAttempt.dispatchReason = 'app-not-running'
  const [sent] = parseAssignmentStatus(status, status.itemId).targets
  assert.equal(sent.latestAttempt.dispatchReason, 'app-not-running')
  assert.equal(sent.observation.version, null)
})

test('App Auto-Patch is offered its build version only', () => {
  const versions = { shortVersion: '4.1.0', buildVersion: '160' }
  assert.deepEqual(
    versionFieldChoices({
      bundleIdentifier: 'xyz.techitout.appAutoPatch',
      ...versions,
    }),
    ['CFBundleVersion'],
  )
  assert.deepEqual(
    versionFieldChoices({ bundleIdentifier: 'com.example.tool', ...versions }),
    ['CFBundleShortVersionString', 'CFBundleVersion'],
  )
})
