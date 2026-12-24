import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/effective-policy/effective-policy-api.ts',
)
const {
  formatEffectivePolicySource,
  EffectivePolicySummary,
  OmittedPolicyPanel,
  TapTrustPanel,
} = await server.ssrLoadModule(
  '/src/features/effective-policy/EffectivePolicyPage.tsx',
)
const { createElement } = await import('react')
const { renderToStaticMarkup } = await import('react-dom/server')
test.after(async () => {
  await server.close()
})

test('effective-policy parser keeps source attribution and acknowledgement separate', () => {
  const result = api.parseEffectivePolicyExplanation(validExplanation())

  assert.equal(result.lastAcknowledgedAt, '2026-08-28T00:00:00Z')
  assert.equal(result.entries[0].source.selector, 'group')
})

test('terms the device platform does not take are listed with the reason', () => {
  const explanation = validExplanation()
  explanation.omitted = [
    {
      path: 'casks.required[0]',
      value: 'homebrew/cask/firefox',
      reason: 'platform-unsupported',
    },
  ]
  const result = api.parseEffectivePolicyExplanation(explanation)
  const markup = renderToStaticMarkup(
    createElement(OmittedPolicyPanel, { omitted: result.omitted }),
  )
  assert.match(markup, /casks\.required\[0\]/)
  assert.match(markup, /Not available on this platform/)
  assert.deepEqual(
    api.parseEffectivePolicyExplanation(validExplanation()).omitted,
    [],
  )
})

test('device effective policy names its scoped source and keeps its revision separate', () => {
  const scoped = validExplanation()
  scoped.source.selector = 'device'
  scoped.source.group = null
  const markup = renderToStaticMarkup(
    createElement(EffectivePolicySummary, { explanation: scoped }),
  )
  assert.match(markup, /Effective revision 4/)
  assert.match(markup, /Selected baseline revision 2/)
  assert.match(markup, /Device-scoped activation/)
  const fleet = { ...scoped, source: { ...scoped.source, selector: 'fleet' } }
  assert.match(
    renderToStaticMarkup(
      createElement(EffectivePolicySummary, { explanation: fleet }),
    ),
    /Fleet baseline/,
  )
})

test('a policy acknowledgement and Brewfile contribution do not verify tap trust', () => {
  const explanation = validExplanation()
  explanation.entries.push({
    path: 'allowedTaps[0]',
    value: 'example/tools',
    source: explanation.source,
  })
  const result = api.parseEffectivePolicyExplanation(explanation)
  const admission = result.entries.find(
    (entry) => entry.path === 'allowedTaps[0]',
  )
  assert.equal(admission?.value, 'example/tools')
  const label = formatEffectivePolicySource(admission.source, admission.path)
  assert.match(label, /Admission only/)
  assert.doesNotMatch(label, /Brewfiles: Base/)
  for (const snapshot of [
    result,
    { ...result, entries: [], lastAcknowledgedAt: null },
  ]) {
    const markup = renderToStaticMarkup(
      createElement(EffectivePolicySummary, { explanation: snapshot }),
    )
    assert.match(markup, /Allowed taps are admission only/)
    const trust = renderToStaticMarkup(
      createElement(TapTrustPanel, { trust: snapshot.tapTrust }),
    )
    assert.match(trust, /has not reported its trusted taps/)
    assert.match(trust, /Not reported/)
    assert.doesNotMatch(trust, />Trusted</)
  }
})

test('trusted taps show their remote, source, refusals and what the device reported', () => {
  const explanation = validExplanation()
  explanation.tapTrust = {
    ...explanation.tapTrust,
    taps: [
      ...explanation.tapTrust.taps,
      {
        identity: 'example/extras',
        remote: 'https://git.example/example/extras.git',
        sources: ['allowed-policy'],
        brewfiles: [],
      },
    ],
    refused: [
      { identity: 'example/unknown', reason: 'remote-absent' },
      { identity: 'example/unreadable', reason: 'remote-unreadable' },
    ],
    report: {
      state: 'verified',
      observedAt: '2026-12-22T09:00:00Z',
      receivedAt: '2026-12-22T09:00:01Z',
      appliedTaps: ['example/tools'],
    },
  }
  const { tapTrust } = api.parseEffectivePolicyExplanation(explanation)
  const markup = renderToStaticMarkup(
    createElement(TapTrustPanel, { trust: tapTrust }),
  )
  assert.match(markup, /https:\/\/github\.com\/example\/homebrew-tools/)
  assert.match(markup, /Brewfile: Base/)
  assert.match(markup, />Policy</)
  assert.match(markup, />Trusted</)
  assert.match(markup, />Not trusted</)
  assert.match(markup, /No remote is known for this tap/)
  assert.match(markup, /fleet policy names a remote for it, use the same one/)
  assert.match(markup, /options that BrewMDM cannot read/)
  assert.match(markup, /last checked its trusted taps/)
})

test('a device whose agent has no tap trust is not shown as trusting any tap', () => {
  const { tapTrust } = validExplanation()
  const markup = renderToStaticMarkup(
    createElement(TapTrustPanel, {
      trust: {
        ...tapTrust,
        supported: false,
        unsupportedReason: 'agent-not-ready',
        delivered: false,
      },
    }),
  )
  assert.match(markup, /This device gets no trusted taps/)
  assert.doesNotMatch(markup, />Trusted</)
})

test('each reason a device cannot be paired is read and told apart', () => {
  const told = [
    'agent-not-ready',
    'mac-not-proven',
    'pairing-withdrawn',
    'token-contested',
    'enrolment-changed',
    'link-not-verified',
  ].map((unsupportedReason) => {
    const explanation = validExplanation()
    Object.assign(explanation.tapTrust, {
      supported: false,
      unsupportedReason,
      delivered: false,
    })
    const { tapTrust } = api.parseEffectivePolicyExplanation(explanation)
    const markup = renderToStaticMarkup(
      createElement(TapTrustPanel, { trust: tapTrust }),
    )
    assert.match(markup, /This device gets no trusted taps\./)
    // A paired Mac whose agent reads only group locks still gets its lock.
    assert.doesNotMatch(markup, /lock/)
    return markup
  })
  assert.equal(new Set(told).size, told.length)
})

test('a set the device has not fetched is shown as waiting, not as unsupported', () => {
  const { tapTrust } = validExplanation()
  const markup = renderToStaticMarkup(
    createElement(TapTrustPanel, {
      trust: { ...tapTrust, supported: true, delivered: false, report: null },
    }),
  )
  assert.match(markup, /has not fetched this set yet/)
  assert.match(markup, />Not reported</)
  assert.doesNotMatch(markup, /gets no trusted taps/)
  assert.doesNotMatch(markup, />Trusted</)
})

test('effective-policy parser rejects malformed attribution envelopes', () => {
  const cases = [
    ['unknown top-level field', (value) => (value.extra = true)],
    [
      'unsupported device without a reason',
      (value) => (value.tapTrust.supported = false),
    ],
    [
      'unknown unsupported reason',
      (value) =>
        Object.assign(value.tapTrust, {
          supported: false,
          unsupportedReason: 'other',
        }),
    ],
    [
      'supported device with a reason',
      (value) => (value.tapTrust.unsupportedReason = 'mac-not-proven'),
    ],
    ['noncanonical device ID', (value) => (value.deviceId = 'device')],
    [
      'non-RFC3339 acknowledgement timestamp',
      (value) => (value.lastAcknowledgedAt = '2026-08-28'),
    ],
    [
      'out-of-range acknowledgement hour',
      (value) => (value.lastAcknowledgedAt = '2026-08-28T24:00:00Z'),
    ],
    ['empty group name', (value) => (value.source.group.name = '')],
    ['noncanonical group ID', (value) => (value.source.group.id = 'group')],
    ['group selector without a group', (value) => (value.source.group = null)],
    ['unknown entry field', (value) => (value.entries[0].unexpected = true)],
    ['duplicate entry path', (value) => value.entries.push(value.entries[0])],
    ['missing tap trust', (value) => delete value.tapTrust],
    [
      'unknown tap source',
      (value) => (value.tapTrust.taps[0].sources = ['inventory']),
    ],
    [
      'tap both trusted and refused',
      (value) =>
        value.tapTrust.refused.push({
          identity: 'example/tools',
          reason: 'remote-conflict',
        }),
    ],
    [
      'unavailable report with applied taps',
      (value) =>
        (value.tapTrust.report = {
          state: 'unavailable',
          observedAt: '2026-12-22T09:00:00Z',
          receivedAt: '2026-12-22T09:00:01Z',
          appliedTaps: [],
        }),
    ],
  ]
  for (const [label, mutate] of cases) {
    const candidate = validExplanation()
    mutate(candidate)
    assert.throws(
      () => api.parseEffectivePolicyExplanation(candidate),
      undefined,
      label,
    )
  }
})

function validExplanation() {
  return {
    deviceId: '11111111-1111-4111-8111-111111111111',
    baselineRevision: 2,
    effectiveRevision: 4,
    lastAcknowledgedAt: '2026-08-28T00:00:00Z',
    source: {
      policyRevision: 2,
      selector: 'group',
      group: {
        id: '22222222-2222-4222-8222-222222222222',
        name: 'Engineering',
      },
      brewfiles: [{ id: '33333333-3333-4333-8333-333333333333', name: 'Base' }],
    },
    entries: [
      {
        path: 'formulae.allowed[0]',
        value: 'homebrew/core/curl',
        source: {
          policyRevision: 2,
          selector: 'group',
          group: {
            id: '22222222-2222-4222-8222-222222222222',
            name: 'Engineering',
          },
          brewfiles: [
            { id: '33333333-3333-4333-8333-333333333333', name: 'Base' },
          ],
        },
      },
    ],
    tapTrust: {
      supported: true,
      unsupportedReason: null,
      delivered: true,
      taps: [
        {
          identity: 'example/tools',
          remote: 'https://github.com/example/homebrew-tools',
          sources: ['delivered-brewfile'],
          brewfiles: [
            { id: '33333333-3333-4333-8333-333333333333', name: 'Base' },
          ],
        },
      ],
      refused: [],
      report: null,
    },
  }
}

test('effective-policy parser refuses an un-attributed entry', () => {
  assert.throws(() =>
    api.parseEffectivePolicyExplanation({
      deviceId: 'id',
      baselineRevision: 1,
      effectiveRevision: null,
      lastAcknowledgedAt: null,
      source: {
        policyRevision: 1,
        selector: 'fleet',
        group: null,
        brewfiles: [],
      },
      entries: [{ path: 'formulae.allowed[0]', value: 'homebrew/core/curl' }],
    }),
  )
})

test('effective-policy entry source label includes group and Brewfile identity', () => {
  const result = api.parseEffectivePolicyExplanation(validExplanation())
  assert.equal(
    formatEffectivePolicySource(result.entries[0].source),
    'Revision 2 · group · Group Engineering (22222222-2222-4222-8222-222222222222) · Brewfiles: Base (33333333-3333-4333-8333-333333333333)',
  )
})
