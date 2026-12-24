import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import corpus from '../../../../internal/tap/testdata/tap-public-remotes.v1.json' with { type: 'json' }

const server = await createServer({
  server: { middlewareMode: true },
  appType: 'custom',
  logLevel: 'silent',
})
const {
  canonicalTap,
  remoteProblem,
  tapRemoteDraft,
  tapRemoteLabel,
  tapRemoteRefusal,
  tapTrustTerms,
  tapRemoteChanges,
} = await server.ssrLoadModule('/src/features/policy-terms/tap-remotes.ts')

test.after(async () => {
  await server.close()
})

test('the console gives the server’s verdict on every shared remote', () => {
  for (const { remote, expected } of corpus)
    assert.equal(remoteProblem(remote) === null, expected === 'accept', remote)
})

test('a remote the server would refuse says why', () => {
  for (const remote of [
    'http://git.example.com/acme/tools',
    'https://someone@git.example.com/acme/tools',
    'https://git.example.com:8443/acme/tools',
    'https://git.example.com/acme/tools?ref=main',
    'https://git.example.com/acme/tools/',
    'https://git.example.com/acme/../tools',
    'https://git.example.com',
    'https://git.example.com/acme/my tools',
    'https://git.example.com/acme/(tools)',
    'https://git.example.com/acme/%2e',
    'https://git.example.com/acme/100%25',
  ])
    assert.equal(typeof remoteProblem(remote), 'string', remote)
  assert.equal(remoteProblem('https://git.example.com/acme/my%20tools'), null)
})

test('a tap has one canonical name', () => {
  assert.equal(canonicalTap('Acme/homebrew-Tools'), 'acme/tools')
  // As taptrust.CanonicalIdentity: Homebrew drops only a lower-case prefix.
  assert.equal(canonicalTap('Acme/Homebrew-Tools'), 'Acme/Homebrew-Tools')
  assert.equal(canonicalTap('linuxbrew/linuxbrew-core'), 'homebrew/core')
})

test('the terms sent are those the form shows for allowed taps', () => {
  const draft = tapRemoteDraft([
    { identity: 'acme/homebrew-tools', remote: 'https://git.example.com/a' },
    { identity: 'gone/tools', remote: 'https://git.example.com/b' },
  ])
  assert.deepEqual(tapTrustTerms(['acme/tools', 'homebrew/core'], draft), [
    { identity: 'acme/tools', remote: 'https://git.example.com/a' },
  ])
  assert.deepEqual(tapTrustTerms(['acme/tools'], { 'acme/tools': '  ' }), [])
  assert.deepEqual(tapRemoteChanges(draft, ['acme/tools'], draft), [
    'Remote for gone/tools will be removed with its tap (was https://git.example.com/b).',
  ])
  assert.deepEqual(
    tapRemoteChanges(draft, ['acme/tools', 'gone/tools'], {
      'acme/tools': 'https://git.example.com/c',
    }),
    [
      'Remote for acme/tools will change from https://git.example.com/a to https://git.example.com/c.',
      'Remote for gone/tools will be removed (was https://git.example.com/b); the default remote applies.',
    ],
  )
})

test('two remotes under two names of one tap are both shown and refused', () => {
  const draft = tapRemoteDraft([
    { identity: 'acme/homebrew-tools', remote: 'https://git.example.com/a' },
    { identity: 'acme/tools', remote: 'https://git.example.com/b' },
  ])
  assert.equal(
    draft['acme/tools'],
    'https://git.example.com/a https://git.example.com/b',
  )
  assert.match(remoteProblem(draft['acme/tools']), /more than one remote/u)
})

test('each allowed tap says where it comes from', () => {
  const draft = { 'acme/tools': 'https://git.example.com/a' }
  assert.equal(tapRemoteLabel('homebrew/core', draft), 'Official Homebrew tap')
  assert.equal(tapRemoteLabel('acme/tools', draft), 'https://git.example.com/a')
  assert.equal(
    tapRemoteLabel('acme/other', draft),
    'Default remote: https://github.com/acme/homebrew-other',
  )
})

test('a refusal marks the tap at the position the server names', () => {
  const sent = [
    { identity: 'acme/one', remote: 'https://git.example.com/one' },
    { identity: 'acme/two', remote: 'https://git.example.com/two' },
  ]
  for (const field of ['remote', 'identity'])
    assert.deepEqual(
      tapRemoteRefusal(`tapTrustTerms.1.${field}`, 'Too long.', sent),
      { tap: 'acme/two', text: 'Too long.' },
    )
  // About the whole list, or a position that was not sent: no one field.
  for (const parameter of ['tapTrustTerms', 'tapTrustTerms.2.remote'])
    assert.deepEqual(tapRemoteRefusal(parameter, 'Too many.', sent), {
      tap: null,
      text: 'Too many.',
    })
  for (const parameter of [null, 'allowedTaps', 'tapTrustTerms.x.remote'])
    assert.equal(tapRemoteRefusal(parameter, 'Refused.', sent), null)
})
