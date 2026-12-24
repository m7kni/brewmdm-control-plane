import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import limits from '../../../../api/remediation-limits.v1.json' with { type: 'json' }

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const model = await server.ssrLoadModule(
  '/src/features/remediation/remediation-thresholds.ts',
)
const editors = await server.ssrLoadModule(
  '/src/features/remediation/RemediationThresholdsEditor.tsx',
)
const { consoleRoutes, consoleRouteForPath } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
test.after(async () => {
  await server.close()
})

const settings = {
  globalEnabled: true,
  minimumSeverity: 'high',
  minimumConfidence: 0.8,
  minimumDwellSeconds: 21600,
  maximumEvidenceAgeSeconds: 86400,
  remediateKnownExploited: true,
  manualHalted: false,
  failureHalted: false,
  revision: 4,
  items: [
    {
      ring: 'canary',
      enabled: true,
      waveLimit: 3,
      rateWindowSeconds: 7200,
      changedAt: 'x',
      revision: 9,
    },
  ],
}

test('editing thresholds preserves the exact stored confidence from GET to PUT', async (t) => {
  const { getRemediationSettings, setGlobalRemediation } =
    await server.ssrLoadModule('/src/features/remediation/remediation-api.ts')
  const originalDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture' }
  t.after(() => {
    if (originalDocument === undefined) delete globalThis.document
    else globalThis.document = originalDocument
  })

  const puts = []
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    const method = init.method ?? 'GET'
    if (method === 'GET' && path === '/api/v1/remediation') {
      return Response.json({
        ...settings,
        minimumConfidence: 0.12345678901234566,
        promotedRings: [],
        excludedPackages: [],
        excludedGroupIds: [],
      })
    }
    if (method === 'PUT' && path === '/api/v1/remediation/global') {
      puts.push(JSON.parse(init.body))
      return new Response(null, { status: 204 })
    }
    assert.fail(`Unexpected request: ${method} ${path}`)
  })

  const basis = await getRemediationSettings()
  const draft = model.thresholdDraftFrom(basis)
  assert.equal(Object.hasOwn(draft, 'confidencePercent'), false)
  await model.saveThresholds(
    { read: getRemediationSettings, writeGlobal: setGlobalRemediation },
    basis,
    {
      ...draft,
      minimumSeverity: 'critical',
      minimumDwellSeconds: '7200',
      maximumEvidenceAgeSeconds: '3600',
    },
  )
  assert.deepEqual(puts, [
    {
      enabled: true,
      minimumSeverity: 'critical',
      minimumConfidence: 0.12345678901234566,
      minimumDwellSeconds: 7200,
      maximumEvidenceAgeSeconds: 3600,
      remediateKnownExploited: true,
      manualHalted: false,
      expectedRevision: 4,
    },
  ])
})

test('an invalid draft is reported field by field', () => {
  const draft = {
    minimumSeverity: 'medium',
    minimumDwellSeconds: '0',
    maximumEvidenceAgeSeconds: '',
  }
  const errors = model.validateThresholdDraft(draft)
  assert.deepEqual(Object.keys(errors).sort(), [
    'maximumEvidenceAgeSeconds',
    'minimumDwellSeconds',
    'minimumSeverity',
  ])
  assert.deepEqual(
    model.validateThresholdDraft(model.thresholdDraftFrom(settings)),
    {},
  )
  assert.deepEqual(
    Object.keys(
      model.validateRingRateDraft({
        waveLimit: '1001',
        rateWindowSeconds: '0',
      }),
    ).sort(),
    ['rateWindowSeconds', 'waveLimit'],
  )
})

test('saving thresholds keeps untouched controls as they are now, not as the page saw them', async () => {
  const written = []
  const draft = {
    ...model.thresholdDraftFrom(settings),
    minimumSeverity: 'critical',
  }
  // Another administrator halted remediation and cleared known-exploited since the page loaded.
  const latest = {
    ...settings,
    manualHalted: true,
    remediateKnownExploited: false,
    globalEnabled: false,
    revision: 5,
  }
  await model.saveThresholds(
    {
      read: async () => latest,
      writeGlobal: async (c) => void written.push(c),
    },
    settings,
    draft,
  )
  assert.deepEqual(written, [
    {
      enabled: false,
      minimumSeverity: 'critical',
      minimumConfidence: 0.8,
      minimumDwellSeconds: 21600,
      maximumEvidenceAgeSeconds: 86400,
      remediateKnownExploited: false,
      manualHalted: true,
      expectedRevision: 5,
    },
  ])
})

test('a concurrent threshold change is refused and nothing is written', async () => {
  const written = []
  for (const change of [
    { minimumDwellSeconds: 3600 },
    { minimumConfidence: 0.95 },
  ]) {
    await assert.rejects(
      model.saveThresholds(
        {
          read: async () => ({ ...settings, ...change, revision: 5 }),
          writeGlobal: async (c) => void written.push(c),
        },
        settings,
        { ...model.thresholdDraftFrom(settings), minimumSeverity: 'critical' },
      ),
      model.ConcurrentChangeError,
    )
  }
  assert.equal(written.length, 0)
})

test('an invalid draft never reaches the API', async () => {
  let reads = 0
  await assert.rejects(
    model.saveThresholds(
      {
        read: async () => (reads++, settings),
        writeGlobal: async () => assert.fail('written'),
      },
      settings,
      { ...model.thresholdDraftFrom(settings), minimumDwellSeconds: '0' },
    ),
  )
  assert.equal(reads, 0)
})

test('ring limit and window save together and keep the ring enabled flag current', async () => {
  const written = []
  const latest = {
    ...settings,
    items: [{ ...settings.items[0], enabled: false, revision: 10 }],
  }
  await model.saveRingRate(
    {
      read: async () => latest,
      writeRing: async (...a) => void written.push(a),
    },
    'canary',
    { waveLimit: 3, rateWindowSeconds: 7200 },
    { waveLimit: '5', rateWindowSeconds: '3600' },
  )
  assert.deepEqual(written, [['canary', false, 5, 3600, 10]])
  await assert.rejects(
    model.saveRingRate(
      {
        read: async () => ({
          ...settings,
          items: [{ ...settings.items[0], rateWindowSeconds: 60 }],
        }),
        writeRing: async () => assert.fail('written'),
      },
      'canary',
      { waveLimit: 3, rateWindowSeconds: 7200 },
      { waveLimit: '5', rateWindowSeconds: '3600' },
    ),
    model.ConcurrentChangeError,
  )
})

test('the editors show the effective thresholds, units and the limit with its window', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const html = renderToStaticMarkup(
    createElement(editors.GlobalThresholdsEditor, {
      basis: settings,
      busy: false,
      error: 'Eligibility thresholds could not be saved.',
      onSave: () => undefined,
    }),
  )
  assert.match(html, /<option[^>]*value="high"[^>]*>high<\/option>/u)
  assert.match(html, /<option[^>]*value="critical"/u)
  assert.doesNotMatch(html, /value="medium"/u)
  assert.doesNotMatch(html, /confidence/iu)
  assert.match(html, /Promotion dwell/u)
  assert.match(html, /Maximum evidence age/u)
  assert.match(html, /<option[^>]*value="hours"/u)
  assert.match(
    html,
    /minimum severity high, promotion dwell 6 hours, evidence no older than 1 day/u,
  )
  assert.match(html, /Known-exploited findings can bypass minimum severity/u)
  assert.match(
    html,
    /first observation of the formula on the device in every ring/u,
  )
  const withoutPriority = renderToStaticMarkup(
    createElement(editors.GlobalThresholdsEditor, {
      basis: { ...settings, remediateKnownExploited: false },
      busy: false,
      error: null,
      onSave: () => undefined,
    }),
  )
  assert.doesNotMatch(withoutPriority, /can bypass minimum severity/u)
  assert.match(
    html,
    /role="alert"[^>]*>Eligibility thresholds could not be saved\./u,
  )
  const ring = renderToStaticMarkup(
    createElement(editors.RingRateEditor, {
      ring: 'canary',
      setting: settings.items[0],
      busy: false,
      error: null,
      onSave: () => undefined,
    }),
  )
  assert.match(ring, /Maximum upgrades per window/u)
  assert.match(ring, /Rate window/u)
  assert.match(ring, /Up to 3 upgrades per 2 hours/u)
})

test('a ring distinguishes absent and disabled saved rate limits', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const render = (setting) =>
    renderToStaticMarkup(
      createElement(editors.RingRateEditor, {
        ring: 'early',
        setting,
        busy: false,
        error: null,
        onSave: () => undefined,
      }),
    )
  const initial = render(undefined)
  assert.match(initial, /No saved rate limit/u)
  assert.doesNotMatch(initial, /Up to 1 upgrade/u)
  const disabled = render({ ...settings.items[0], enabled: false })
  assert.match(disabled, /Saved limit for when this ring is enabled/u)
  assert.match(disabled, /3 upgrades per 2 hours/u)
})

test('the remediation editor is reachable from Settings', () => {
  const route = consoleRoutes.find(({ id }) => id === 'remediation-settings')
  assert.equal(route.section, 'Settings')
  assert.equal(route.tab, 'governance')
  assert.equal(
    consoleRouteForPath('/settings/remediation')?.id,
    'remediation-settings',
  )
})

test('every bound accepts and refuses exactly what the server does', () => {
  const draft = model.thresholdDraftFrom(settings)
  const ring = { waveLimit: '3', rateWindowSeconds: '7200' }
  const threshold = (field, value) =>
    model.validateThresholdDraft({ ...draft, [field]: String(value) })[field]
  const rate = (field, value) =>
    model.validateRingRateDraft({ ...ring, [field]: String(value) })[field]
  for (const [check, field] of [
    [threshold, 'minimumDwellSeconds'],
    [threshold, 'maximumEvidenceAgeSeconds'],
    [rate, 'rateWindowSeconds'],
  ]) {
    assert.equal(check(field, limits.durationMinimumSeconds), undefined)
    assert.ok(check(field, limits.durationMinimumSeconds - 1))
    assert.equal(check(field, limits.durationMaximumSeconds), undefined)
    assert.ok(check(field, limits.durationMaximumSeconds + 1))
  }
  assert.equal(rate('waveLimit', limits.waveLimitMinimum), undefined)
  assert.ok(rate('waveLimit', limits.waveLimitMinimum - 1))
  assert.equal(rate('waveLimit', limits.waveLimitMaximum), undefined)
  assert.ok(rate('waveLimit', limits.waveLimitMaximum + 1))
})

test('effective durations are stated exactly, not rounded to a larger unit', () => {
  assert.match(
    model.describeEffectiveThresholds({
      ...settings,
      minimumDwellSeconds: 90000,
      maximumEvidenceAgeSeconds: 3661,
    }),
    /promotion dwell 25 hours, evidence no older than 3661 seconds/u,
  )
})

test('another switch keeps thresholds and rates as they are now, not as the page saw them', async () => {
  const latest = {
    ...settings,
    minimumSeverity: 'critical',
    minimumConfidence: 0.95,
    minimumDwellSeconds: 60,
    maximumEvidenceAgeSeconds: 120,
    manualHalted: true,
    revision: 6,
    items: [
      {
        ...settings.items[0],
        waveLimit: 9,
        rateWindowSeconds: 60,
        revision: 11,
      },
    ],
  }
  const written = []
  await model.saveGlobalSwitches(
    {
      read: async () => latest,
      writeGlobal: async (c) => void written.push(c),
    },
    { remediateKnownExploited: false },
  )
  assert.deepEqual(written, [
    {
      enabled: true,
      minimumSeverity: 'critical',
      minimumConfidence: 0.95,
      minimumDwellSeconds: 60,
      maximumEvidenceAgeSeconds: 120,
      remediateKnownExploited: false,
      manualHalted: true,
      expectedRevision: 6,
    },
  ])
  const rings = []
  await model.saveRingEnabled(
    { read: async () => latest, writeRing: async (...a) => void rings.push(a) },
    'canary',
    false,
  )
  assert.deepEqual(rings, [['canary', false, 9, 60, 11]])
})
