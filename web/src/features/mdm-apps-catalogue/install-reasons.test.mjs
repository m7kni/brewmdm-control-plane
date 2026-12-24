import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { installOutcomeText } = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/AssignmentDeviceLicences.tsx',
)
const { installWaitingReasons } = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/install-waiting-reasons.ts',
)

test('an install waiting reason is shown in words, never as its code', () => {
  const reasons = [
    ...Object.keys(installWaitingReasons),
    'optional-needs-os-17.2',
  ]
  for (const reason of reasons) {
    const text = installOutcomeText({ state: 'blocked', reason })
    assert.ok(!text.includes(reason), text)
  }
})

test('a refused mode change says which mode the app is still on, in any state', () => {
  for (const state of ['installed', 'declaration-assigned']) {
    const text = installOutcomeText({
      state,
      reason: null,
      installMode: 'Required',
      modeChangeReason: 'delivery-unavailable',
    })
    assert.ok(
      text.includes(
        `Still Required: ${installWaitingReasons['delivery-unavailable']}`,
      ),
      text,
    )
  }
})
