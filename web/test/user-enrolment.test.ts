import assert from 'node:assert/strict'
import test from 'node:test'
import contactVectors from '../../internal/runtimesettings/testdata/organisation-values.v1.json' with { type: 'json' }

import {
  enrolmentOutcomeMessage,
  issueEnrolmentDownload,
  parseEnrolmentOutcome,
  parseEnrolmentPage,
} from '../src/lib/user-enrolment.ts'

const page = {
  schemaVersion: 1,
  open: true,
  organisation: {
    displayName: contactVectors.name.accepted[0],
    supportEmail: contactVectors.supportEmail.accepted[0],
  },
  signedIn: true,
  expiresAt: '2031-02-03T04:05:06Z',
  profile: { offered: true, issued: false },
  agent: { offered: true, issued: true },
  agentVersion: '1.2.3',
}

test('the enrolment page parses the exact server shape', () => {
  const { schemaVersion: _, ...want } = page
  assert.deepEqual(parseEnrolmentPage(page), want)
  const fullContact = {
    ...page.organisation,
    helpDeskName: contactVectors.name.accepted[1],
    supportPhone: contactVectors.supportPhone.accepted[0],
    supportLink: contactVectors.supportLink.accepted[0],
  }
  for (const organisation of [{}, fullContact]) {
    assert.deepEqual(
      parseEnrolmentPage({ ...page, organisation }).organisation,
      organisation,
    )
  }
  for (const malformed of [
    null,
    { ...page, extra: true },
    { ...page, schemaVersion: 2 },
    { ...page, signedIn: false },
    { ...page, expiresAt: null },
    { ...page, profile: { offered: true } },
    { ...page, organisation: undefined },
    { ...page, organisation: { ...page.organisation, supportLink: null } },
    { ...page, organisation: { ...page.organisation, supportPhone: '' } },
  ])
    assert.throws(() => parseEnrolmentPage(malformed))
  for (const field of ['provider', 'account', 'role', 'user']) {
    assert.throws(() => parseEnrolmentPage({ ...page, [field]: true }))
    assert.throws(() =>
      parseEnrolmentPage({
        ...page,
        organisation: { ...fullContact, [field]: fullContact.displayName },
      }),
    )
  }
})

test('a confirmed Mac requires a signed-in session that issued a profile', () => {
  assert.equal(parseEnrolmentPage(page).profileEnrolled, undefined)
  const confirmed = {
    ...page,
    profile: { offered: true, issued: true },
    profileEnrolled: true,
  }
  assert.equal(parseEnrolmentPage(confirmed).profileEnrolled, true)
  assert.throws(() => parseEnrolmentPage({ ...page, profileEnrolled: true }))
  assert.throws(() =>
    parseEnrolmentPage({ ...confirmed, profileEnrolled: false }),
  )
})

test('only an issued, unconfirmed profile can expire', () => {
  const expired = {
    ...page,
    profile: { offered: true, issued: true },
    profileExpired: true,
  }
  assert.equal(parseEnrolmentPage(expired).profileExpired, true)
  assert.throws(() => parseEnrolmentPage({ ...page, profileExpired: true }))
  assert.throws(() => parseEnrolmentPage({ ...expired, profileEnrolled: true }))
  assert.throws(() => parseEnrolmentPage({ ...expired, profileExpired: false }))
})

test('administrator delivery leaves the profile and contact but offers no agent', () => {
  const split = {
    ...page,
    agent: { offered: false, issued: false },
    agentVersion: null,
    agentAdministratorDelivery: true,
  }
  const parsed = parseEnrolmentPage(split)
  assert.equal(parsed.agentAdministratorDelivery, true)
  assert.deepEqual(parsed.profile, page.profile)
  assert.deepEqual(parsed.organisation, page.organisation)
  assert.throws(() => parseEnrolmentPage({ ...split, agent: page.agent }))
  assert.throws(() =>
    parseEnrolmentPage({ ...split, agentVersion: page.agentVersion }),
  )
})

test('the signed-out response has no saved contact or download offers', () => {
  const signedOut = {
    ...page,
    organisation: {},
    signedIn: false,
    expiresAt: null,
    profile: { offered: false, issued: false },
    agent: { offered: false, issued: false },
    agentVersion: null,
  }
  assert.equal(parseEnrolmentPage(signedOut).signedIn, false)
  assert.deepEqual(parseEnrolmentPage(signedOut).organisation, {})
  assert.throws(() =>
    parseEnrolmentPage({ ...signedOut, organisation: page.organisation }),
  )
  assert.throws(() =>
    parseEnrolmentPage({ ...signedOut, profile: page.profile }),
  )
  assert.throws(() =>
    parseEnrolmentPage({ ...signedOut, agentAdministratorDelivery: true }),
  )
  assert.throws(() =>
    parseEnrolmentPage({ ...signedOut, profileEnrolled: true }),
  )
})

test('only the closed outcomes are shown, and a refusal never says why', () => {
  assert.equal(parseEnrolmentOutcome('group-not-allowed'), null)
  assert.equal(
    enrolmentOutcomeMessage(parseEnrolmentOutcome('signed-in')),
    null,
  )
  assert.match(
    enrolmentOutcomeMessage(parseEnrolmentOutcome('refused')) ?? '',
    /cannot enrol a Mac here/,
  )
})

test('each refusal of a download is its own closed result', async (context) => {
  const requests: [string, RequestInit | undefined][] = []
  let status = 200
  context.mock.method(
    globalThis,
    'fetch',
    async (path: string, init?: RequestInit) => {
      requests.push([path, init])
      return new Response(status === 200 ? 'profile' : '{}', { status })
    },
  )
  const issued = await issueEnrolmentDownload('profile')
  assert.equal(issued.status, 'issued')
  assert.equal(requests[0]?.[0], '/api/v1/user-enrolment/profile')
  assert.equal(requests[0]?.[1]?.method, 'POST')
  for (const [code, want] of [
    [401, 'signed-out'],
    [403, 'refused'],
    [409, 'already-issued'],
    [503, 'failed'],
  ] as const) {
    status = code
    assert.equal((await issueEnrolmentDownload('agent-setup')).status, want)
  }
})
