// Test-only process-edge observer: serves the exact built app through Vite's
// supported preview middleware. Browser POSTs continue unchanged to this origin.
// Driver control requests configure the existing synthetic response, never
// supply security-header observations. No production validation is simulated.
import { preview } from 'vite'
import mdmRefusals from '../../../internal/httpapi/testdata/mdm-enrolment-read/refusals.json' with { type: 'json' }
import mdmList from '../../../internal/httpapi/testdata/mdm-enrolment-read/list.json' with { type: 'json' }
import mdmDetail from '../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json' with { type: 'json' }
import mdmActivationLock from '../../../internal/httpapi/testdata/mdm-enrolment-read/activation-lock.json' with { type: 'json' }
import { fileURLToPath } from 'node:url'
import ownerFixture from './owner-device-fixture.json' with { type: 'json' }
import oidcRefusal from './oidc-refusal.json' with { type: 'json' }
import adeSession from '../../../internal/httpapi/testdata/ade-read/session.json' with { type: 'json' }
import adeList from '../../../internal/httpapi/testdata/ade-read/list.json' with { type: 'json' }
import adeDetail from '../../../internal/httpapi/testdata/ade-read/detail.json' with { type: 'json' }
import adeEnrolment from '../../../internal/httpapi/testdata/ade-read/enrolment.json' with { type: 'json' }
import adeEndpoint from '../../../internal/httpapi/testdata/ade-read/endpoint.json' with { type: 'json' }
import adeNoToken from '../../../internal/httpapi/testdata/ade-read/no-token.json' with { type: 'json' }
import adeNoTokenDetail from '../../../internal/httpapi/testdata/ade-read/no-token-detail.json' with { type: 'json' }
import adeEmpty from '../../../internal/httpapi/testdata/ade-read/empty.json' with { type: 'json' }
import adeDeleted from '../../../internal/httpapi/testdata/ade-read/deleted-active.json' with { type: 'json' }
import adeUnavailable from '../../../internal/httpapi/testdata/ade-read/unavailable.json' with { type: 'json' }

const webRoot = fileURLToPath(new URL('../../', import.meta.url))
const fixtures = new Map()
const observations = new Map()
// playwright.config.ts passes the port it validated in ./local-origin.ts.
const port = Number(process.env.BREWMDM_E2E_PORT ?? '4173')
const origin = `http://127.0.0.1:${port}`

async function body(request) {
  let text = ''
  for await (const chunk of request) {
    text += chunk
    if (Buffer.byteLength(text) > 1024 * 1024)
      throw new Error('local fixture input exceeds bound')
  }
  return text
}
function json(response, status, value) {
  response.writeHead(status, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
  })
  response.end(JSON.stringify(value))
}
const server = await preview({
  root: webRoot,
  preview: {
    host: '127.0.0.1',
    port,
    strictPort: true,
    headers: {
      'Content-Security-Policy':
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Frame-Options': 'DENY',
      'Cross-Origin-Opener-Policy': 'same-origin',
    },
  },
  plugins: [
    {
      name: 'p1-wire-observer',
      configurePreviewServer(server) {
        server.middlewares.use(async (request, response, next) => {
          const url = new URL(request.url, origin)
          const { pathname: path } = url
          // The refusal response is pinned to the served Go callback by
          // TestServingOIDCHumanSessionAndIndependentAuthorities. Chromium
          // sends the requests and follows that same wire response; this
          // receiver does not implement provider or admission policy.
          const oidcStart = '/api/v1/auth/oidc/start'
          const oidcProvider = '/__p1wire/oidc-provider'
          const oidcCallback = '/api/v1/auth/oidc/callback'
          if ([oidcStart, oidcProvider, oidcCallback].includes(path)) {
            if (
              request.method !== 'GET' ||
              request.headers['sec-fetch-site'] !== 'same-origin' ||
              request.headers['sec-fetch-mode'] !== 'navigate' ||
              request.headers['sec-fetch-dest'] !== 'document' ||
              !request.headers.accept?.includes('text/html')
            )
              return json(response, 400, { error: 'fixture-navigation' })
            if (path === oidcStart) {
              response.writeHead(303, {
                Location: oidcProvider,
                'Set-Cookie':
                  '__Host-brewmdm-oidc-correlation=fixture-correlation; Path=/; HttpOnly; Secure; SameSite=Lax',
              })
            } else if (path === oidcProvider) {
              response.writeHead(303, {
                Location:
                  oidcCallback +
                  '?state=fixture-state&code=fixture-code&session_state=%2Fdevices#fixture-fragment',
              })
            } else {
              if (
                url.searchParams.get('state') !== 'fixture-state' ||
                url.searchParams.get('code') !== 'fixture-code' ||
                !request.headers.cookie
                  ?.split('; ')
                  .includes(
                    '__Host-brewmdm-oidc-correlation=fixture-correlation',
                  )
              )
                return json(response, 409, { error: 'fixture-attempt' })
              response.writeHead(oidcRefusal.status, oidcRefusal.headers)
            }
            return response.end()
          }
          // Synthetic session projection over real same-origin transport. It
          // proves browser/client ingress, not production authentication.
          if (
            path === '/api/v1/session' &&
            request.headers['x-fleet-session-fixture'] === 'owner'
          ) {
            if (request.method !== 'GET')
              return json(response, 405, { error: 'fixture-method' })
            const witness = request.headers['x-fleet-session-witness']
            if (
              typeof witness !== 'string' ||
              !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
                witness,
              )
            )
              return json(response, 400, { error: 'fixture-witness' })
            const key = `${path}/${witness}`
            const previous = observations.get(key)
            // Bind evidence to this case's actual request, not the shared path.
            // Retain conjunctive verdicts: later requests/reads cannot hide a
            // negative, and another parallel case cannot consume this witness.
            observations.set(key, {
              key,
              method: request.method,
              sameOrigin:
                (previous?.sameOrigin ?? true) &&
                request.headers['sec-fetch-site'] === 'same-origin',
              cors:
                (previous?.cors ?? true) &&
                request.headers['sec-fetch-mode'] === 'cors',
              // Session discovery is the anonymous-capable GET, not a fleet
              // POST: it sends cookies but no X-CSRF-Token header.
              csrfHeaderAbsent:
                (previous?.csrfHeaderAbsent ?? true) &&
                request.headers['x-csrf-token'] === undefined,
              csrfCookiePresent:
                (previous?.csrfCookiePresent ?? true) &&
                (request.headers.cookie?.includes(
                  '__Host-brewmdm-csrf=fleet-browser-csrf',
                ) ??
                  false),
              count: (previous?.count ?? 0) + 1,
            })
            return json(
              response,
              200,
              request.headers['x-ade-fixture-mode']
                ? adeSession
                : ownerFixture.authResponses.getSession,
            )
          }
          // ADE navigation uses the same real-HTTP observer, with only the
          // captured response mode supplied by the driver. Security-header
          // verdicts come exclusively from this receiver, never route fixtures.
          const adePaths = [
            '/api/v1/mdm/ade-devices',
            `/api/v1/mdm/ade-devices/${adeDetail.device.id}`,
            `/api/v1/mdm/enrolments/${adeDetail.device.enrollment.active.enrolmentId}/ade`,
            `/api/v1/devices/${adeDetail.device.enrollment.active.agent.deviceId}/ade`,
          ]
          if (adePaths.includes(path)) {
            const witness = request.headers['x-fleet-session-witness']
            const mode = request.headers['x-ade-fixture-mode']
            if (
              typeof witness !== 'string' ||
              !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
                witness,
              ) ||
              !['observed', 'no-token', 'empty', 'error', 'deleted'].includes(
                mode,
              )
            )
              return json(response, 400, { error: 'fixture-witness' })
            const key = `/api/v1/ade-wire/${witness}${path}`
            const previous = observations.get(key)
            const cookie = request.headers.cookie
              ?.split(';')
              .map((part) => part.trim())
              .find((part) => part.startsWith('__Host-brewmdm-csrf='))
              ?.slice('__Host-brewmdm-csrf='.length)
            observations.set(key, {
              key,
              method: request.method,
              sameOrigin:
                (previous?.sameOrigin ?? true) &&
                request.headers['sec-fetch-site'] === 'same-origin',
              cors:
                (previous?.cors ?? true) &&
                request.headers['sec-fetch-mode'] === 'cors',
              csrfMatches:
                (previous?.csrfMatches ?? true) &&
                typeof cookie === 'string' &&
                cookie.length > 0 &&
                request.headers['x-csrf-token'] === cookie,
              forbiddenHeadersAbsent:
                (previous?.forbiddenHeadersAbsent ?? true) &&
                request.headers['content-type'] === undefined &&
                request.headers['content-encoding'] === undefined &&
                request.headers['idempotency-key'] === undefined,
              count: (previous?.count ?? 0) + 1,
            })
            if (request.method !== 'GET')
              return json(response, 405, { error: 'fixture-method' })
            if (mode === 'error') return json(response, 503, adeUnavailable)
            if (path === adePaths[0])
              return json(
                response,
                200,
                mode === 'no-token'
                  ? adeNoToken
                  : mode === 'empty'
                    ? adeEmpty
                    : mode === 'deleted'
                      ? adeDeleted
                      : adeList,
              )
            if (
              path === adePaths[1] &&
              (mode === 'observed' || mode === 'no-token')
            )
              return json(
                response,
                200,
                mode === 'no-token' ? adeNoTokenDetail : adeDetail,
              )
            if (mode === 'observed' && path === adePaths[2])
              return json(response, 200, adeEnrolment)
            if (mode === 'observed' && path === adePaths[3])
              return json(response, 200, adeEndpoint)
            return json(response, 503, adeUnavailable)
          }
          // The value-free Activation Lock status the enrolment detail reads;
          // the server's own Status encoding (TestActivationLockStatusConsoleFixture).
          if (
            path ===
            `/api/v1/mdm/enrolments/${mdmActivationLock.enrolmentId}/activation-lock`
          ) {
            if (request.method !== 'GET')
              return json(response, 405, { error: 'fixture-method' })
            return json(response, 200, mdmActivationLock)
          }
          if (
            path === '/api/v1/mdm/enrolment-rebind-refusals' ||
            path === '/api/v1/mdm/enrolments' ||
            path === `/api/v1/mdm/enrolments/${mdmDetail.enrolment.enrolmentId}`
          ) {
            if (request.method !== 'GET')
              return json(response, 405, { error: 'fixture-method' })
            const previous = observations.get(path)
            // Aggregate actual receiver headers across concurrent browser proofs.
            // No driver fixture can supply these observations. There are only
            // three fixed enrolment read keys; retained state lasts this process.
            observations.set(path, {
              method: request.method,
              sameOrigin:
                (previous?.sameOrigin ?? true) &&
                request.headers['sec-fetch-site'] === 'same-origin',
              cors:
                (previous?.cors ?? true) &&
                request.headers['sec-fetch-mode'] === 'cors',
              count: (previous?.count ?? 0) + 1,
            })
            return json(
              response,
              200,
              path === '/api/v1/mdm/enrolment-rebind-refusals'
                ? mdmRefusals
                : path === '/api/v1/mdm/enrolments'
                  ? mdmList
                  : mdmDetail,
            )
          }
          const fileVaultRotation =
            /^\/api\/v1\/mdm\/filevault\/devices\/[^/]+\/recovery-key\/rotations$/.test(
              path,
            )
          if (
            !fileVaultRotation &&
            ![
              '/__p1wire/fixture',
              '/__p1wire/observation',
              '/api/v1/mdm/profile-editors/sysext',
              '/api/v1/mdm/profile-editors/filevault',
            ].includes(path)
          )
            return next()
          try {
            if (request.method !== 'POST')
              return json(response, 405, { error: 'fixture-method' })
            if (path === '/__p1wire/fixture') {
              const fixture = JSON.parse(await body(request))
              if (
                typeof fixture.key !== 'string' ||
                typeof fixture.body !== 'string' ||
                ![202, 400, 403, 409, 503].includes(fixture.status) ||
                fixtures.has(fixture.key) ||
                fixtures.size >= 16
              )
                return json(response, 400, { error: 'fixture-input' })
              fixtures.set(fixture.key, fixture)
              return json(response, 200, { configured: true })
            }
            if (path === '/__p1wire/observation') {
              const { key } = JSON.parse(await body(request))
              const observed = observations.get(key)
              if (!observed)
                return json(response, 409, { error: 'wire-not-observed' })
              if (
                key !== '/api/v1/mdm/enrolment-rebind-refusals' &&
                !key.startsWith('/api/v1/mdm/enrolments') &&
                !key.startsWith('/api/v1/session/') &&
                !key.startsWith('/api/v1/ade-wire/')
              )
                observations.delete(key)
              return json(response, 200, observed)
            }
            const key = fileVaultRotation
              ? path
              : request.headers['idempotency-key']
            const fixture = fixtures.get(key)
            if (!fixture)
              return json(response, 409, { error: 'fixture-not-configured' })
            fixtures.delete(key)
            if ((await body(request)) !== fixture.body)
              return json(response, 400, { error: 'wire-body-mismatch' })
            // Only this actual HTTP receiver supplies the witness. Never read
            // these fields from fixture/control JSON or inject browser headers.
            const observed = {
              'sec-fetch-site': request.headers['sec-fetch-site'] ?? null,
              'sec-fetch-mode': request.headers['sec-fetch-mode'] ?? null,
              safeOrigin:
                request.headers.origin === origin
                  ? 'same-origin'
                  : 'unexpected',
              method: request.method,
              status: fixture.status,
              ...(fileVaultRotation
                ? {
                    csrfMatches:
                      typeof request.headers['x-csrf-token'] === 'string' &&
                      request.headers.cookie
                        ?.split(';')
                        .some(
                          (part) =>
                            part.trim() ===
                            `__Host-brewmdm-csrf=${request.headers['x-csrf-token']}`,
                        ) === true,
                    idempotencyAbsent:
                      request.headers['idempotency-key'] === undefined,
                    jsonContentType:
                      request.headers['content-type'] === 'application/json',
                  }
                : {}),
            }
            observations.set(key, observed)
            console.info('P1WIRE receiver', JSON.stringify(observed))
            return json(response, fixture.status, fixture.json)
          } catch {
            // Never echo request data, keys or headers into an error/log.
            return json(response, 500, { error: 'fixture-failure' })
          }
        })
      },
    },
  ],
})
server.httpServer.requestTimeout = 10_000
// Playwright's ordinary webServer owns this server-only fixture's lifecycle.
// The lifetime bounds unattended use without truncating the full CI suite.
let resolveStopped
const stopped = new Promise((resolve) => {
  resolveStopped = resolve
})
let closing = false
async function shutdown() {
  if (closing) return
  closing = true
  clearTimeout(lifetime)
  fixtures.clear()
  observations.clear()
  const cleanupBound = setTimeout(() => {
    console.error('P1WIRE fixture cleanup deadline exceeded')
    process.exit(1)
  }, 5000)
  try {
    await server.close()
  } catch {
    process.exitCode = 1
    console.error('P1WIRE fixture cleanup failed')
  } finally {
    clearTimeout(cleanupBound)
    process.removeListener('SIGINT', shutdown)
    process.removeListener('SIGTERM', shutdown)
    resolveStopped()
  }
}
const lifetime = setTimeout(
  () => {
    process.exitCode = 1
    console.error('P1WIRE fixture lifetime exceeded')
    void shutdown()
  },
  45 * 60 * 1000,
)
process.once('SIGINT', shutdown)
process.once('SIGTERM', shutdown)
await stopped
