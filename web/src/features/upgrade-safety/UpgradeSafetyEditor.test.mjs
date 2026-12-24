import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { authoredUpgradeSafety, upgradeSafetyDraft, UpgradeSafetyForm } =
  await server.ssrLoadModule(
    '/src/features/upgrade-safety/UpgradeSafetyEditor.tsx',
  )
const { createPolicyTermsApi } = await server.ssrLoadModule(
  '/src/features/policy-terms/policy-terms-api.ts',
)

const rule = {
  package: { kind: 'formula', identity: 'homebrew/core/hello' },
  targetVersion: '2.0',
  blockingBehavior: 'defer',
  blockingProcesses: [{ kind: 'bundle-identifier', value: 'com.example.App' }],
  deadlineOffsetSeconds: 0,
}
const upgradeSafety = {
  quietHours: { startMinute: 1320, endMinute: 60, timeZone: 'Europe/London' },
  packages: [rule],
}
const policy = {
  revision: 7,
  formulae: { required: ['homebrew/core/hello', 'homebrew/core/tree'] },
  casks: { allowed: ['homebrew/cask/example'], required: [] },
  upgradeSafety,
}

test('the fleet form renders persisted rules and can only add required packages', () => {
  const html = renderToStaticMarkup(
    createElement(UpgradeSafetyForm, { policy, disabled: false, onSaved() {} }),
  )
  assert.match(html, /<form[ >]/)
  assert.match(html, /value="22:00"/)
  assert.match(html, /value="01:00"/)
  assert.match(html, /value="2\.0"/)
  assert.match(html, /value="0"/)
  assert.match(html, /value="formula:homebrew\/core\/tree"/)
  assert.doesNotMatch(
    html,
    /value="(?:formula:homebrew\/core\/hello|cask:homebrew\/cask\/example)"/,
  )
})

test('upgrade safety saves only the loaded revision and reviewed rules, retaining null and zero', async () => {
  const draft = upgradeSafetyDraft(upgradeSafety)
  assert.deepEqual(authoredUpgradeSafety(draft), upgradeSafety)
  const blank = { ...draft, rules: [{ ...draft.rules[0], offset: '' }] }
  assert.deepEqual(authoredUpgradeSafety(blank)?.packages, [
    { ...rule, deadlineOffsetSeconds: null },
  ])
  assert.equal(
    authoredUpgradeSafety({
      ...draft,
      rules: [{ ...draft.rules[0], offset: '0.5' }],
    }),
    null,
  )
  assert.equal(
    authoredUpgradeSafety({
      ...draft,
      rules: [{ ...draft.rules[0], blockers: '' }],
    }),
    null,
  )
  const api = createPolicyTermsApi({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    idempotencyKey: () => 'test-upgrade-safety-key',
    fetch: async (path, request) => {
      assert.equal(path, '/api/v1/policy/terms/activate')
      assert.equal(request.method, 'POST')
      assert.equal(request.credentials, 'same-origin')
      assert.equal(request.headers['X-CSRF-Token'], 'fixture')
      assert.equal(
        request.headers['Idempotency-Key'],
        'test-upgrade-safety-key',
      )
      assert.deepEqual(JSON.parse(request.body), {
        expectedRevision: 7,
        upgradeSafety,
      })
      return Response.json({ status: 'activated' })
    },
  })
  assert.deepEqual(
    await api.activateUpgradeSafety(
      policy.revision,
      authoredUpgradeSafety(draft),
    ),
    { status: 'activated' },
  )
})
