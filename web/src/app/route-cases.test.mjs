import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

// The nightly browser route suite walks e2e/routes.ts. This checks the list on
// every pull request, so a new console route does not first fail at night.
const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { consoleRoutes: manifest } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const { consoleRoutes: cases, consoleRouteHeadings } =
  await server.ssrLoadModule('/e2e/routes.ts')

test.after(async () => {
  await server.close()
})

test('every console route has a browser route case', () => {
  assert.deepEqual(
    [...cases].sort(),
    manifest
      // The compatibility redirect is tested on its canonical enrolment record.
      .map((route) =>
        route.id === 'mdm-posture-device'
          ? `/devices/enrolments/${route.testPath.split('/').at(-1)}?tab=compliance`
          : route.testPath,
      )
      .sort(),
  )
})

test('every browser route case names its loaded heading', () => {
  assert.deepEqual(
    cases.filter((route) => !consoleRouteHeadings.get(route)),
    [],
  )
})
