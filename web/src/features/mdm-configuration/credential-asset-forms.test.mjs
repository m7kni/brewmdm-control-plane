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
const forms = await server.ssrLoadModule(
  '/src/features/mdm-configuration/credential-asset-forms.ts',
)
const decode = (built) => JSON.parse(new TextDecoder().decode(built.bytes))

test('a SCEP form builds the credential document', () => {
  const built = forms.buildCredentialAsset('scep', {
    URL: 'https://scep.example.test/pkiclient.exe',
    Challenge: 'fixture-challenge',
    Keysize: '2048',
    'Key Type': 'RSA',
    'Key Usage': '5',
    CAFingerprint: 'AB:CD:ef',
    Subject: 'CN=host.example\nO=Example',
    'SubjectAltName.dNSName': 'host.example.test',
  })
  assert.equal(built.ok, true)
  assert.equal(built.contentType, 'application/json')
  assert.deepEqual(decode(built), {
    URL: 'https://scep.example.test/pkiclient.exe',
    Challenge: 'fixture-challenge',
    Keysize: 2048,
    'Key Type': 'RSA',
    'Key Usage': 5,
    CAFingerprint: 'q83v',
    Subject: [[['CN', 'host.example']], [['O', 'Example']]],
    SubjectAltName: { dNSName: 'host.example.test' },
  })
})

test('a SCEP form refuses a missing URL and malformed numbers', () => {
  const built = forms.buildCredentialAsset('scep', { Keysize: 'big' })
  assert.equal(built.ok, false)
  assert.ok(built.errors.URL)
  assert.ok(built.errors.Keysize)
  assert.equal(
    forms.buildCredentialAsset('scep', { URL: 'scep.example.test' }).ok,
    false,
  )
  assert.equal(
    forms.buildCredentialAsset('scep', { URL: 'https://x.test', Subject: 'CN' })
      .ok,
    false,
  )
})

test('an identity form needs the file and always sends Password', () => {
  assert.equal(forms.buildCredentialAsset('identity', {}).ok, false)
  const built = forms.buildCredentialAsset('identity', {
    Identity: 'UDEyLWZpeHR1cmU=',
  })
  assert.equal(built.ok, true)
  assert.deepEqual(decode(built), {
    Identity: 'UDEyLWZpeHR1cmU=',
    Password: '',
  })
  assert.equal(
    forms.buildCredentialAsset('identity', { Identity: 'not base64!' }).ok,
    false,
  )
})

test('a user name and password form builds the credential document', () => {
  assert.equal(forms.buildCredentialAsset('userpassword', {}).ok, false)
  const built = forms.buildCredentialAsset('userpassword', {
    UserName: 'fixture-user',
    Password: 'fixture-password',
  })
  assert.equal(built.ok, true)
  assert.deepEqual(decode(built), {
    UserName: 'fixture-user',
    Password: 'fixture-password',
  })
  assert.deepEqual(
    decode(forms.buildCredentialAsset('userpassword', { UserName: 'u' })),
    { UserName: 'u' },
  )
  assert.equal(
    forms.credentialAssetKinds['com.apple.asset.credential.userpassword'],
    'userpassword',
  )
})

test('the picker offers only independently assignable declaration types', () => {
  const asset = (payloadType) => ({
    family: 'declaration',
    class: 'asset',
    payloadType,
  })
  for (const bare of ['acme', 'scep', 'identity', 'usernameandpassword'])
    assert.equal(forms.independentlyAssignable(asset(bare)), false, bare)
  for (const type of [
    'com.apple.asset.useridentity',
    'com.apple.asset.data',
    'com.apple.asset.credential.acme',
    'com.apple.asset.credential.certificate',
    'com.apple.asset.credential.identity',
    'com.apple.asset.credential.scep',
    'com.apple.asset.credential.userpassword',
  ])
    assert.equal(forms.independentlyAssignable(asset(type)), true, type)
  assert.equal(
    forms.independentlyAssignable({
      family: 'profile',
      class: 'profile',
      payloadType: 'acme',
    }),
    true,
  )
  assert.equal(
    forms.inlineAssetPayloadTypes.has('com.apple.asset.useridentity'),
    true,
  )
})

test('an ACME form builds booleans, key and subject', () => {
  const built = forms.buildCredentialAsset('acme', {
    DirectoryURL: 'https://acme.example.test/directory',
    ClientIdentifier: 'device-1',
    KeyType: 'ECSECPrimeRandom',
    KeySize: '384',
    HardwareBound: 'true',
    Subject: 'CN=device-1',
    ExtendedKeyUsage: '1.3.6.1.5.5.7.3.2\n1.3.6.1.5.5.7.3.4',
  })
  assert.equal(built.ok, true)
  assert.deepEqual(decode(built), {
    DirectoryURL: 'https://acme.example.test/directory',
    ClientIdentifier: 'device-1',
    KeyType: 'ECSECPrimeRandom',
    KeySize: 384,
    HardwareBound: true,
    Subject: [[['CN', 'device-1']]],
    ExtendedKeyUsage: ['1.3.6.1.5.5.7.3.2', '1.3.6.1.5.5.7.3.4'],
  })
  assert.equal(forms.buildCredentialAsset('acme', {}).ok, false)
})

test('secret members are named by the keys the server masks', async () => {
  const rules = JSON.parse(
    await (
      await import('node:fs/promises')
    ).readFile(
      new URL(
        '../../../../internal/auditexport/sensitive_key_rules.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  const normalise = (key) => key.toLowerCase().replace(/[_-]/gu, '')
  const masked = (key) =>
    rules.exact.includes(normalise(key)) ||
    rules.fragments.some((fragment) => normalise(key).includes(fragment)) ||
    rules.tailWords.some((word) => normalise(key).endsWith(word))
  for (const keys of Object.values(forms.secretCredentialKeys))
    for (const key of keys) assert.ok(masked(key), key)
  assert.deepEqual(forms.secretCredentialKeys.scep, ['Challenge'])
})

test('the form renders secret fields as password inputs and no raw file for SCEP', async () => {
  const { CredentialAssetForm } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/CredentialAssetForm.tsx',
  )
  const scep = renderToStaticMarkup(
    createElement(CredentialAssetForm, {
      kind: 'scep',
      values: {},
      fileName: '',
      onValuesChange() {},
      onChange() {},
    }),
  )
  assert.match(
    scep,
    /id="credential-Challenge"[^>]*type="password"|type="password"[^>]*id="credential-Challenge"/u,
  )
  assert.doesNotMatch(scep, /type="file"/u)
  const identity = renderToStaticMarkup(
    createElement(CredentialAssetForm, {
      kind: 'identity',
      values: {},
      fileName: '',
      onValuesChange() {},
      onChange() {},
    }),
  )
  assert.match(identity, /type="file"/u)
  assert.match(identity, /type="password"/u)
})

test('an ACME key type left on its displayed default builds as RSA', () => {
  const built = forms.buildCredentialAsset('acme', {
    DirectoryURL: 'https://acme.example.test/directory',
    ClientIdentifier: 'device-1',
    KeySize: '2048',
    HardwareBound: 'false',
    Subject: 'CN=device-1',
  })
  assert.equal(built.ok, true, JSON.stringify(built.errors))
  assert.equal(JSON.parse(new TextDecoder().decode(built.bytes)).KeyType, 'RSA')
  // An optional select that shows "Not set" stays out of the document.
  const scep = forms.buildCredentialAsset('scep', {
    URL: 'https://scep.example.test',
  })
  assert.equal(
    'Key Type' in JSON.parse(new TextDecoder().decode(scep.bytes)),
    false,
  )
})

test('the form is controlled by its owner so a step change does not lose the draft', async () => {
  const { CredentialAssetForm } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/CredentialAssetForm.tsx',
  )
  const html = renderToStaticMarkup(
    createElement(CredentialAssetForm, {
      kind: 'scep',
      values: { URL: 'https://scep.example.test/pkiclient.exe', Name: 'ca' },
      fileName: '',
      onValuesChange() {},
      onChange() {},
    }),
  )
  assert.match(html, /value="https:\/\/scep\.example\.test\/pkiclient\.exe"/u)
  assert.match(html, /value="ca"/u)
  const { readFile } = await import('node:fs/promises')
  const page = await readFile(
    new URL('./ConfigurationBuilderPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(
    page,
    /credentialDraft/u,
    'the workspace owns the credential values',
  )
})

test('only a file-backed asset carries an upload', () => {
  const asset = (payloadType) => ({ class: 'asset', payloadType })
  assert.equal(forms.carriesUpload(asset('com.apple.asset.data')), true)
  assert.equal(
    forms.carriesUpload(asset('com.apple.asset.credential.scep')),
    true,
  )
  assert.equal(
    forms.carriesUpload(asset('com.apple.asset.useridentity')),
    false,
  )
  assert.equal(
    forms.carriesUpload({
      class: 'configuration',
      payloadType: 'com.apple.configuration.passcode.settings',
    }),
    false,
  )
})
