import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import adeSession from '../../internal/httpapi/testdata/ade-read/session.json' with { type: 'json' }
import ownerFixture from '../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const webRoot = fileURLToPath(new URL('..', import.meta.url))
const srcRoot = join(webRoot, 'src')
const serverCompositionPath = new URL(
  '../../internal/httpapi/oidc_only_composition.go',
  import.meta.url,
)

function walkProductionSources(dir) {
  const files = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) {
      files.push(...walkProductionSources(full))
    } else if (
      entry.isFile() &&
      /\.(?:ts|tsx|js|mjs)$/.test(entry.name) &&
      !/(?:\.test\.|-tests\.|\.fixture\.)/.test(entry.name)
    ) {
      files.push(full)
    }
  }
  return files
}

function loadRetiredHumanRoutePatterns() {
  const source = readFileSync(serverCompositionPath, 'utf8')
  const match = source.match(
    /var retiredHumanRoutes = map\[string\]\[\]string\{([\s\S]*?)\n\}/,
  )
  assert.ok(match, 'failed to locate retiredHumanRoutes in Go composition')
  const block = match[1]
  const routes = [...block.matchAll(/"(\/api\/v1\/[^"]+)"/g)].map(
    (entry) => entry[1],
  )
  assert.ok(
    block.includes('obs.RouteMagicLinkConfirmation'),
    'expected magic-link confirmation route constant',
  )
  routes.push('/email/confirm')
  for (const revealChallenge of [
    '/api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal-challenge',
    '/api/v1/mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal-challenge',
  ]) {
    assert.ok(
      routes.includes(revealChallenge),
      `expected retired route ${revealChallenge}`,
    )
  }
  // A key written as a new Go constant would be skipped by the literal match.
  assert.equal(
    routes.length,
    block.split('\n').filter((line) => line.trim() !== '').length,
    'every retiredHumanRoutes entry must be read',
  )
  assert.ok(
    routes.length >= 28,
    `expected full retiredHumanRoutes inventory, got ${routes.length}`,
  )
  return routes
}

function routeToSourcePattern(route) {
  const escaped = route
    .replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\\\{[^}]+\\\}/g, '[^/\'"`\\s]+')
  return new RegExp(escaped)
}

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true, hmr: false },
})
const { createAuthClient } = await server.ssrLoadModule('/src/auth-client.ts')
const { createOwnerApiClient } = await server.ssrLoadModule('/src/admin-api.ts')
const { createAccessApiClient } = await server.ssrLoadModule(
  '/src/features/access/access-api.ts',
)
const { consoleRoutes } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const { editorEntries } = await server.ssrLoadModule(
  '/src/features/settings-directory/settings-directory.ts',
)
const { consoleRoutes: e2eRoutes } =
  await server.ssrLoadModule('/e2e/routes.ts')

test.after(async () => {
  await server.close()
})

// #1669 AC4: every console production source and API client aligns with the
// server's OIDC-only retired route inventory.
test('no console production source references a retired human authentication route', () => {
  const retiredRoutes = loadRetiredHumanRoutePatterns()
  const files = walkProductionSources(srcRoot)
  assert.ok(files.length > 0)

  for (const file of files) {
    const rel = relative(webRoot, file)
    const content = readFileSync(file, 'utf8')
    for (const route of retiredRoutes) {
      if (route === '/api/v1/oidc/connection') {
        // GET /api/v1/oidc/connection is retained; POST is retired.
        assert.doesNotMatch(
          content,
          /['"`]\/api\/v1\/oidc\/connection['"`][^)]*method:\s*['"]POST['"]/,
          `${rel} still posts to retired POST /api/v1/oidc/connection`,
        )
        continue
      }
      assert.doesNotMatch(
        content,
        routeToSourcePattern(route),
        `${rel} still references retired route ${route}`,
      )
    }
  }
})

test('console API clients expose no retired local auth, recovery, invitation or OIDC mutation methods', () => {
  const authClient = createAuthClient({ cookies: () => '' })
  for (const retired of [
    'getSignInOptions',
    'bootstrap',
    'login',
    'stepUp',
    'listCredentials',
    'addCredential',
    'revokeCredential',
    'requestMagicLink',
    'acceptInvitation',
    'clearInvitationAcceptance',
    'requestAuthenticatorLossRecovery',
    'consumeAuthenticatorLossRecovery',
    'registerRecoveredOwnerCredential',
    'signInWithDevelopmentCredential',
  ]) {
    assert.equal(retired in authClient, false, `auth-client.${retired}`)
  }

  const ownerClient = createOwnerApiClient({ cookies: () => '' })
  for (const retired of [
    'configureOIDCConnection',
    'rotateOIDCConnection',
    'createInvitation',
    'resendInvitation',
  ]) {
    assert.equal(retired in ownerClient, false, `admin-api.${retired}`)
  }

  const accessClient = createAccessApiClient({ cookies: () => '' })
  for (const retired of [
    'listInvitations',
    'getRecoveryAddress',
    'registerRecoveryAddress',
  ]) {
    assert.equal(retired in accessClient, false, `access-api.${retired}`)
  }
})

test('generated route manifests and operator settings entries contain no retired local auth entry points', () => {
  const forbiddenRoute =
    /bootstrap|invitation|passkey|magic-link|email\/confirm|development|sign-in-options|authenticator-loss|recovery-address/iu
  for (const route of consoleRoutes) {
    for (const field of [route.id, route.path, route.legacyPath, route.label]) {
      assert.doesNotMatch(
        field,
        forbiddenRoute,
        `route-manifest entry ${route.id} carries retired auth target ${field}`,
      )
    }
  }
  for (const path of e2eRoutes) {
    assert.doesNotMatch(
      path,
      forbiddenRoute,
      `e2e/routes.ts carries retired auth path ${path}`,
    )
  }
  for (const entry of editorEntries) {
    for (const field of [
      entry.id,
      entry.label,
      entry.description,
      entry.href,
      entry.keywords,
    ]) {
      assert.doesNotMatch(
        field,
        forbiddenRoute,
        `settings-directory entry ${entry.id} carries retired auth copy ${field}`,
      )
    }
  }
})

test('Owner session fixtures match the exact OIDC-only projection for each Linux enrolment state', async () => {
  for (const [raw, linuxEnrolmentDisabled] of [
    [ownerFixture.authResponses.getSession, false],
    [adeSession, true],
  ]) {
    const members = [
      'absoluteExpiresAt',
      'authenticated',
      'capabilities',
      'displayName',
      'idleExpiresAt',
      'ownerAuthority',
      'role',
      'scope',
      'userId',
    ]
    if (linuxEnrolmentDisabled) members.push('linuxEnrolmentDisabled')
    // The captured server response carries the persisted Owner grant. The
    // earlier browser fixture still checks reads without an assignment list.
    if (raw === adeSession) {
      members.push('assignments')
      assert.equal(raw.assignments.length, 1)
      assert.equal(
        raw.assignments[0].id,
        '33333333-3333-4333-8333-333333333333',
      )
      assert.equal(raw.assignments[0].role, 'owner')
      assert.equal(raw.assignments[0].limited, false)
    }
    assert.deepEqual(Object.keys(raw).sort(), members.sort())
    const parsed = await createAuthClient({
      fetch: async () => Response.json(raw),
    }).getSession()
    assert.deepEqual(parsed, raw)
    assert.equal(parsed.authenticated, true)
    assert.equal(
      parsed.linuxEnrolmentDisabled,
      linuxEnrolmentDisabled ? true : undefined,
    )
  }
})
