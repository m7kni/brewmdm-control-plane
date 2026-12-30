import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  GlobalRemediationControls,
  globalRemediationConfirmation,
  globalRemediationConfirmationDetails,
  globalRemediationMode,
  ringConfirmationDetails,
  remediationViewState,
  loadRemediationPickerOptions,
} = await server.ssrLoadModule('/src/features/remediation/RemediationPage.tsx')

test.after(async () => {
  await server.close()
})

const { describeEffectiveRingRate } = await server.ssrLoadModule(
  '/src/features/remediation/remediation-thresholds.ts',
)

test('remediation rate windows render as humane durations', () => {
  assert.equal(
    describeEffectiveRingRate({
      waveLimit: 3,
      rateWindowSeconds: 12 * 60 * 60,
    }),
    'Up to 3 upgrades per 12 hours',
  )
  assert.equal(
    describeEffectiveRingRate({
      waveLimit: 3,
      rateWindowSeconds: 30 * 24 * 60 * 60,
    }),
    'Up to 3 upgrades per 30 days',
  )
})

const settings = {
  globalEnabled: true,
  minimumSeverity: 'high',
  minimumConfidence: 0.8,
  minimumDwellSeconds: 3600,
  maximumEvidenceAgeSeconds: 86400,
  manualHalted: false,
  failureHalted: false,
  items: [],
  promotedRings: [],
  excludedPackages: [],
  excludedGroupIds: [],
}

test('remediation loading, error, and loaded states are mutually exclusive', () => {
  assert.equal(remediationViewState(null, null), 'loading')
  assert.equal(remediationViewState(null, 'The request failed.'), 'error')
  assert.equal(remediationViewState(settings, null), 'loaded')
})

test('the global remediation control exposes one current mutually exclusive state', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const markup = renderToStaticMarkup(
    createElement(GlobalRemediationControls, {
      settings,
      busy: false,
      onRequest: () => undefined,
      onClearFailureHalt: () => undefined,
    }),
  )

  assert.match(markup, /role="radiogroup"/)
  assert.equal((markup.match(/type="radio"/g) ?? []).length, 2)
  assert.match(markup, /Automatic remediation is enabled/)
  assert.doesNotMatch(markup, /type="checkbox"/)
})

test('a global remediation state change names its immediate fleet effect before confirmation', () => {
  assert.equal(
    globalRemediationMode({ ...settings, manualHalted: true }),
    'halted',
  )
  assert.match(globalRemediationConfirmation('halted'), /stop immediately/)
  assert.match(globalRemediationConfirmation('enabled'), /resume/)
})

test('global remediation confirmation names the policy object and affected endpoints', () => {
  const confirmation = globalRemediationConfirmationDetails('halted')

  assert.deepEqual(confirmation.object, {
    kind: 'Remediation policy',
    name: 'Global automatic remediation',
  })
  assert.match(confirmation.blastRadius, /all devices/)
  assert.match(confirmation.impact.description, /stop immediately/)
})

test('ring changes name their rollout object, eligible endpoints, and consequence', () => {
  const confirmation = ringConfirmationDetails('early', 'promote', true)
  assert.deepEqual(confirmation.object, {
    kind: 'Remediation rollout',
    name: 'early promotion',
  })
  assert.match(confirmation.blastRadius, /becomes eligible for the early ring/)
  assert.match(confirmation.impact.description, /automatic formula upgrades/)
})

test('remediation exclusion pickers load formulae and group member counts', async () => {
  const options = await loadRemediationPickerOptions(
    {
      getFleetPackages: async () => ({
        items: [
          {
            kind: 'formula',
            identity: 'homebrew/core/curl',
            devicesInstalled: 2,
          },
        ],
      }),
    },
    {
      list: async () => ({
        items: [
          {
            id: '00000000-0000-4000-8000-000000000001',
            name: 'Canary',
            currentRevision: 3,
            endpointCount: 2,
            memberCount: 3,
          },
        ],
        nextCursor: null,
      }),
      read: () => assert.fail('the picker should use the group summary'),
    },
  )
  assert.deepEqual(options, [
    {
      kind: 'package',
      identifier: 'homebrew/core/curl',
      identity: 'homebrew/core/curl',
      packageKind: 'formula',
      context: '2 devices',
    },
    {
      kind: 'group',
      identifier: '00000000-0000-4000-8000-000000000001',
      name: 'Canary',
      memberCount: 2,
      context: 'Revision 3',
    },
  ])
})

test('remediation uses just two group pages for six revision-pinned options', async () => {
  const calls = []
  const groups = Array.from({ length: 6 }, (_, index) => ({
    id: `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`,
    name: `Group ${index + 1}`,
    currentRevision: index + 1,
    endpointCount: index,
    memberCount: index + 1,
  }))
  const options = await loadRemediationPickerOptions(
    { getFleetPackages: async () => ({ items: [] }) },
    {
      list: async (query) => {
        calls.push(query)
        return query?.cursor === 'next'
          ? { items: groups.slice(3), nextCursor: null }
          : { items: groups.slice(0, 3), nextCursor: 'next' }
      },
      read: () => assert.fail('the picker should use the group summary'),
    },
  )
  assert.deepEqual(
    options.map((option) => [
      option.identifier,
      option.memberCount,
      option.context,
    ]),
    groups.map((group) => [
      group.id,
      group.endpointCount,
      `Revision ${group.currentRevision}`,
    ]),
  )
  assert.deepEqual(calls, [undefined, { cursor: 'next' }])
})
