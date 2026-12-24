// Synthetic browser fixture. The adapter never sends API traffic.
import { useEffect, useState } from 'react'
import { createAuthClient } from '../../src/auth-client'
import { createRoot } from 'react-dom/client'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'

const payloadType = 'com.apple.configuration.network.relay'
const relay = {
  family: 'declaration',
  class: 'configuration',
  schema: 'network.relay',
  payloadType,
  title: 'Network Relay',
  help: '',
  support: [],
}
const credentials = [
  ['scep', 'SCEP credential'],
  ['identity', 'PKCS#12 credential'],
  ['userpassword', 'User name and password credential'],
].map(([kind, title]) => ({
  family: 'declaration',
  class: 'asset',
  schema: `credential.${kind}`,
  payloadType: `com.apple.asset.credential.${kind}`,
  title,
  help: '',
  support: [],
  fieldCount: 0,
}))
const stagedAsset: Record<string, Record<string, string>> = {
  'com.apple.asset.credential.scep': {
    URL: 'https://scep.invalid/',
    Challenge: 'fixture-scep-marker',
  },
  'com.apple.asset.credential.identity': {
    Identity: btoa('fixture file, not an identity'),
    Password: 'fixture-identity-marker',
  },
  'com.apple.asset.credential.userpassword': {
    UserName: 'fixture-user-marker',
    Password: 'fixture-password-marker',
  },
}
function credentialPayloadObservation(
  encoded: unknown,
  markers: Record<string, string>,
) {
  if (typeof encoded !== 'string') return 'malformed'
  try {
    const json = new TextDecoder('utf-8', { fatal: true }).decode(
      Uint8Array.from(atob(encoded), (byte) => byte.charCodeAt(0)),
    )
    const values = Object.values(markers)
    let stale = false
    const payload: unknown = JSON.parse(json, (key, value: unknown) => {
      if (
        Object.hasOwn(markers, key) ||
        (typeof value === 'string' &&
          values.some((marker) => value.includes(marker)))
      )
        stale = true
      return value
    })
    if (
      payload === null ||
      typeof payload !== 'object' ||
      Array.isArray(payload)
    )
      return 'malformed'
    return stale ? 'stale' : 'clean'
  } catch {
    return 'malformed'
  }
}

const field = { help: '', support: [], required: true }
const envelope = { format: 'brewmdm.mdm-builder/v1', appleRevision: 'fixture' }
const enrolmentId = '00000000-0000-4000-8000-000000000001'
const declarationId = '00000000-0000-4000-8000-000000000002'
const date = '2026-01-01T00:00:00Z'
const root = document.getElementById('root')!

const firstProof = 'fixture-csrf'
const nextProof = 'fixture-replacement'
const cookieName = '__Host-brewmdm-csrf'
const setProof = (proof: string) => {
  document.cookie = `${cookieName}=${proof}; Path=/; Secure`
}
setProof(firstProof)
let replacementSubject = false
let refuseSave = false
let relayWriter = true
let holdSessionRead = false
let finishSessionRead: (() => void) | undefined
let holdOrdinarySave = false
let finishOrdinarySave: (() => void) | undefined
window.fetch = async (input, init) => {
  const path = new URL(String(input), window.location.href).pathname
  const credential = credentials.find(
    (type) => path === `/api/v1/mdm/builder/types/declaration/${type.schema}`,
  )
  if (credential !== undefined)
    return Response.json({ ...envelope, type: { ...credential, fields: [] } })
  switch (path) {
    case '/api/v1/session': {
      const proof = new Headers(init?.headers).get('X-CSRF-Token')
      const eligible =
        relayWriter &&
        proof !== null &&
        document.cookie === `${cookieName}=${proof}`
      const session = {
        authenticated: true,
        userId: replacementSubject
          ? '00000000-0000-4000-8000-000000000004'
          : '00000000-0000-4000-8000-000000000003',
        displayName: null,
        role: relayWriter ? 'owner' : 'auditor',
        ownerAuthority: relayWriter,
        capabilities: ['fleet.read'],
        scope: 'general',
        idleExpiresAt: '2099-01-01T00:00:00Z',
        absoluteExpiresAt: '2099-01-01T00:00:00Z',
        ...(eligible ? { protectedRelayWriteEligible: true } : {}),
      }
      const response = Response.json(session)
      if (holdSessionRead) {
        holdSessionRead = false
        await new Promise<void>((resolve) => (finishSessionRead = resolve))
        const readBody = response.json.bind(response)
        response.json = async () => {
          const body: unknown = await readBody()
          root.dataset.fixtureSession = 'held-response-read'
          return body
        }
      }
      return response
    }
    case '/api/v1/mdm/builder/library':
      return Response.json({ status: 'empty', readAt: date, items: [] })
    case '/api/v1/mdm/builder/types':
      return Response.json({
        ...envelope,
        types: [{ ...relay, fieldCount: 4 }, ...credentials],
      })
    case '/api/v1/mdm/builder/types/declaration/network.relay':
      return Response.json({
        ...envelope,
        type: {
          ...relay,
          fields: [
            {
              ...field,
              path: 'Relays',
              wireKey: 'Relays',
              title: 'Relays',
              valueType: 'array',
            },
            {
              ...field,
              path: 'Relays.Relay',
              wireKey: 'Relay',
              title: 'Relay',
              valueType: 'dictionary',
              arrayItem: true,
            },
            {
              ...field,
              path: 'Relays.Relay.HTTP2RelayURL',
              wireKey: 'HTTP2RelayURL',
              title: 'HTTP/2 relay URL',
              valueType: 'string',
              required: false,
            },
            {
              ...field,
              path: 'Relays.Relay.HTTP3RelayURL',
              wireKey: 'HTTP3RelayURL',
              title: 'HTTP/3 relay URL',
              valueType: 'string',
              required: false,
            },
          ],
        },
      })
    case '/api/v1/mdm/enrolments':
      return Response.json({
        enrolments: [
          {
            enrolmentId,
            platform: 'macos',
            modelFamily: 'Mac',
            osVersion: null,
            state: 'active',
            correlation: 'uncorrelated',
            lastSeenAt: date,
            createdAt: date,
            apns: {
              lastOutcome: null,
              lastOutcomeAt: null,
              contactAfterAcceptance: null,
            },
            enrolmentType: 'device',
            supervised: true,
            ade: false,
            bootstrapEscrow: 'absent',
            serialNumber: null,
          },
        ],
        nextCursor: null,
      })
    case '/api/v1/mdm/declarations': {
      const proof = new Headers(init?.headers).get('X-CSRF-Token')
      if (document.cookie === `${cookieName}=${nextProof}`) {
        root.dataset.fixtureSave =
          proof === firstProof ? 'stale-proof-refused' : 'unexpected'
        return new Response(null, { status: 403 })
      }
      if (refuseSave) {
        root.dataset.fixtureSave = 'writer-refused'
        return new Response(null, { status: 403 })
      }
      const body = JSON.parse(String(init?.body))
      const credentialType = credentials.find(
        (type) => type.payloadType === body.type,
      )
      if (credentialType !== undefined) {
        const markers = stagedAsset[credentialType.payloadType]
        if (
          init?.method === 'POST' &&
          body.class === 'asset' &&
          body.identifier === 'example.test.credential-after'
        ) {
          // Expose only the known fixture type and verdicts, never payload data.
          const payload = credentialPayloadObservation(body.payload, markers)
          root.dataset.fixtureFreshCredentialType = credentialType.payloadType
          root.dataset.fixtureFreshCredentialPayload = payload
          root.dataset.fixtureFreshCredentialAsset = Object.hasOwn(
            body,
            'asset',
          )
            ? 'present'
            : 'absent'
          return new Response(null, { status: 400 })
        }
        const actual = body.asset
        let observed = 'unexpected'
        if (actual?.contentType === 'application/json') {
          const decoded = JSON.parse(atob(actual.contentBase64))
          const expected = Object.entries(markers)
          if (
            Object.keys(decoded).length === expected.length &&
            expected.every(([key, marker]) => decoded[key] === marker)
          )
            observed = 'staged'
        }
        root.dataset.fixtureCredentialSave = observed
        // Observe the wire shape, but never accept even a synthetic asset.
        return new Response(null, { status: 400 })
      }
      if (holdOrdinarySave && body.protectedValues === undefined) {
        holdOrdinarySave = false
        root.dataset.fixtureSave = 'ordinary-pending'
        await new Promise<void>((resolve) => (finishOrdinarySave = resolve))
        return Response.json({ state: 'saved', declarationId }, { status: 201 })
      }
      const entry = body.protectedValues?.[0]
      const accepted =
        init?.method === 'POST' &&
        init.credentials === 'same-origin' &&
        init.cache === 'no-store' &&
        proof === firstProof &&
        body.type === payloadType &&
        body.enrolmentIds?.length === 1 &&
        body.enrolmentIds[0] === enrolmentId &&
        body.protectedValues?.length === 1 &&
        entry?.relayIndex === 0 &&
        entry.header === 'Authorization' &&
        entry.value === 'fixture-value' &&
        !atob(body.payload).includes('fixture-value')
      root.dataset.fixtureSave = accepted ? 'protected' : 'unexpected'
      return accepted
        ? Response.json({ state: 'saved', declarationId }, { status: 201 })
        : new Response(null, { status: 400 })
    }
    default:
      return new Response(null, { status: 404 })
  }
}

const router = createMemoryRouter(
  [
    {
      path: '/library',
      lazy: async () => ({
        Component: (
          await import('../../src/features/mdm-configuration/ConfigurationLibraryPage')
        ).ConfigurationLibraryPage,
      }),
    },
    {
      path: '/library/configuration/new',
      lazy: async () => ({
        Component: (
          await import('../../src/features/mdm-configuration/ConfigurationBuilderPage')
        ).ConfigurationBuilderPage,
      }),
    },
  ],
  { initialEntries: ['/library'] },
)

const auth = createAuthClient()

function Fixture() {
  const [session, setSession] = useState<object | null>(null)
  useEffect(() => {
    void auth.getSession().then(setSession)
  }, [])
  if (session === null) return null
  return (
    <CapabilityProvider
      role="owner"
      ownerAuthority={true}
      capabilities={['fleet.read']}
      sessionIdentity={session}
    >
      <button onClick={() => setSession({})}>
        Replace with omitted eligibility
      </button>
      <button
        onClick={() => setSession({ protectedRelayWriteEligible: false })}
      >
        Replace with false eligibility
      </button>
      <button onClick={() => void auth.getSession().then(setSession)}>
        Read eligible session
      </button>
      <button
        onClick={() => {
          setProof(nextProof)
          void auth.getSession().then(setSession)
        }}
      >
        Replace with eligible session
      </button>
      <button
        onClick={() => {
          replacementSubject = true
          void auth.getSession().then((view) => {
            root.dataset.fixtureReplacement = view.userId ?? 'missing'
            setSession(view)
          })
        }}
      >
        Publish replacement fixture session
      </button>
      <button onClick={() => setProof(nextProof)}>Replace proof only</button>
      <button onClick={() => setProof(firstProof)}>
        Restore fixture proof
      </button>
      <button onClick={() => (refuseSave = !refuseSave)}>
        Toggle fixture write refusal
      </button>
      <button onClick={() => (relayWriter = !relayWriter)}>
        Toggle fixture server role
      </button>
      <button onClick={() => (holdSessionRead = true)}>
        Hold next session read
      </button>
      <button onClick={() => finishSessionRead?.()}>
        Finish held session read
      </button>
      <button onClick={() => (holdOrdinarySave = true)}>
        Hold next ordinary save
      </button>
      <button onClick={() => finishOrdinarySave?.()}>
        Finish ordinary save
      </button>
      <button
        onClick={() => {
          const cookie = Object.getOwnPropertyDescriptor(
            Document.prototype,
            'cookie',
          )!
          Object.defineProperty(document, 'cookie', {
            configurable: true,
            get() {
              Reflect.deleteProperty(document, 'cookie')
              const before = cookie.get!.call(document) as string
              setProof(nextProof)
              return before
            },
          })
        }}
      >
        Replace proof after next read
      </button>
      <RouterProvider router={router} />
    </CapabilityProvider>
  )
}

createRoot(root).render(<Fixture />)
