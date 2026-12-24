// Typed forms for the data of the credential assets a DDM VPN, mail or
// network configuration references: com.apple.credential.acme, .scep and
// .identity (the PKCS#12 identity). The form builds the one JSON document the
// server checks (internal/mdm/declarative/credential_asset.go), so an operator
// never writes JSON or uploads a raw file. The SCEP challenge, the PKCS#12
// password and the PKCS#12 data are secret: the server masks them by key name
// (Challenge, Password, Identity) in every read and audit record.

export type CredentialAssetKind = 'acme' | 'scep' | 'identity' | 'userpassword'

export const credentialAssetKinds: Readonly<
  Record<string, CredentialAssetKind>
> = {
  'com.apple.asset.credential.acme': 'acme',
  'com.apple.asset.credential.scep': 'scep',
  'com.apple.asset.credential.identity': 'identity',
  'com.apple.asset.credential.userpassword': 'userpassword',
}

/**
 * Asset declarations whose data is in the declaration payload itself (Apple's
 * user identity): no file is uploaded and the server derives no Reference.
 */
export const inlineAssetPayloadTypes: ReadonlySet<string> = new Set([
  'com.apple.asset.useridentity',
])

/**
 * A declaration type an operator can assign on its own. Apple also lists the
 * data formats of its credentials (acme, scep, identity, usernameandpassword)
 * beside the declarations, with a bare payload type: they are the data inside
 * a credential asset, never a declaration, so the picker leaves them out.
 */
export function independentlyAssignable(type: {
  readonly family: string
  readonly class: string
  readonly payloadType: string
}): boolean {
  return (
    type.family !== 'declaration' ||
    type.payloadType.startsWith(`com.apple.${type.class}.`)
  )
}

/**
 * Whether a declaration of this class and type carries an uploaded asset file.
 * Only a file-backed asset does: the inline asset types (user identity) keep
 * their data in the payload and the server refuses an upload for them.
 */
export function carriesUpload(type: {
  readonly class: string
  readonly payloadType: string
}): boolean {
  return (
    type.class === 'asset' && !inlineAssetPayloadTypes.has(type.payloadType)
  )
}

export type CredentialFieldInput =
  'text' | 'secret' | 'integer' | 'select' | 'checkbox' | 'lines' | 'file'

export interface CredentialField {
  readonly key: string
  readonly label: string
  readonly input: CredentialFieldInput
  readonly required: boolean
  readonly help?: string
  readonly options?: readonly string[]
}

export type CredentialValues = Readonly<Record<string, string>>

const subjectAltNames: readonly CredentialField[] = [
  ['rfc822Name', 'Alternative name: email'],
  ['dNSName', 'Alternative name: DNS name'],
  ['uniformResourceIdentifier', 'Alternative name: URI'],
  ['ntPrincipalName', 'Alternative name: NT principal'],
].map(([key, label]) => ({
  key: `SubjectAltName.${key}`,
  label: label ?? key,
  input: 'text' as const,
  required: false,
}))

const subjectHelp = 'One name part per line, as TYPE=value (CN=host.example).'

export const credentialAssetFields: Readonly<
  Record<CredentialAssetKind, readonly CredentialField[]>
> = {
  scep: [
    { key: 'URL', label: 'SCEP server URL', input: 'text', required: true },
    { key: 'Name', label: 'CA name', input: 'text', required: false },
    {
      key: 'Subject',
      label: 'Subject',
      input: 'lines',
      required: false,
      help: subjectHelp,
    },
    {
      key: 'Challenge',
      label: 'Challenge (secret)',
      input: 'secret',
      required: false,
      help: 'Stored as a secret and never shown again.',
    },
    { key: 'Keysize', label: 'Key size', input: 'integer', required: false },
    {
      key: 'Key Type',
      label: 'Key type',
      input: 'select',
      required: false,
      options: ['', 'RSA'],
    },
    {
      key: 'Key Usage',
      label: 'Key usage',
      input: 'select',
      required: false,
      options: ['', '0', '1', '4', '5'],
      help: '0 none, 1 signing, 4 encryption, 5 both.',
    },
    {
      key: 'CAFingerprint',
      label: 'CA fingerprint (hex)',
      input: 'text',
      required: false,
    },
    { key: 'Retries', label: 'Retries', input: 'integer', required: false },
    {
      key: 'RetryDelay',
      label: 'Retry delay (seconds)',
      input: 'integer',
      required: false,
    },
    ...subjectAltNames,
  ],
  userpassword: [
    { key: 'UserName', label: 'User name', input: 'text', required: true },
    {
      key: 'Password',
      label: 'Password (secret)',
      input: 'secret',
      required: false,
      help: 'Stored as a secret and never shown again.',
    },
  ],
  identity: [
    {
      key: 'Identity',
      label: 'PKCS#12 file (secret)',
      input: 'file',
      required: true,
    },
    {
      key: 'Password',
      label: 'PKCS#12 password (secret)',
      input: 'secret',
      required: true,
      help: 'May be empty when the file has no password.',
    },
  ],
  acme: [
    {
      key: 'DirectoryURL',
      label: 'ACME directory URL',
      input: 'text',
      required: true,
    },
    {
      key: 'ClientIdentifier',
      label: 'Client identifier',
      input: 'text',
      required: true,
    },
    {
      key: 'KeyType',
      label: 'Key type',
      input: 'select',
      required: true,
      options: ['RSA', 'ECSECPrimeRandom'],
    },
    { key: 'KeySize', label: 'Key size', input: 'integer', required: true },
    {
      key: 'HardwareBound',
      label: 'Hardware bound key',
      input: 'checkbox',
      required: true,
    },
    {
      key: 'Attest',
      label: 'Attest the key',
      input: 'checkbox',
      required: false,
    },
    {
      key: 'Subject',
      label: 'Subject',
      input: 'lines',
      required: true,
      help: subjectHelp,
    },
    {
      key: 'UsageFlags',
      label: 'Usage flags',
      input: 'integer',
      required: false,
    },
    {
      key: 'ExtendedKeyUsage',
      label: 'Extended key usage OIDs',
      input: 'lines',
      required: false,
      help: 'One object identifier per line.',
    },
    ...subjectAltNames,
  ],
}

export const secretCredentialKeys: Readonly<
  Record<CredentialAssetKind, readonly string[]>
> = {
  scep: ['Challenge'],
  identity: ['Identity', 'Password'],
  acme: [],
  userpassword: ['Password'],
}

export type BuiltCredentialAsset =
  | {
      readonly ok: true
      readonly contentType: 'application/json'
      readonly bytes: Uint8Array
    }
  | { readonly ok: false; readonly errors: Readonly<Record<string, string>> }

const base64Pattern = /^[A-Za-z0-9+/]+={0,2}$/u

function hexToBase64(hex: string): string | null {
  const clean = hex.replace(/[\s:]/gu, '')
  if (clean === '' || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/u.test(clean))
    return null
  let binary = ''
  for (let index = 0; index < clean.length; index += 2)
    binary += String.fromCharCode(parseInt(clean.slice(index, index + 2), 16))
  return btoa(binary)
}

function parseSubject(text: string): string[][][] | null {
  const lines = text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')
  const subject: string[][][] = []
  for (const line of lines) {
    const at = line.indexOf('=')
    if (at < 1 || at === line.length - 1) return null
    subject.push([[line.slice(0, at).trim(), line.slice(at + 1).trim()]])
  }
  return subject
}

/**
 * buildCredentialAsset turns the form values into the asset document, or says
 * which field is wrong. Empty optional members are left out. An empty
 * PKCS#12 password is sent (Apple requires the member).
 */
export function buildCredentialAsset(
  kind: CredentialAssetKind,
  values: CredentialValues,
): BuiltCredentialAsset {
  const errors: Record<string, string> = {}
  const document: Record<string, unknown> = {}
  const altNames: Record<string, string> = {}
  for (const field of credentialAssetFields[kind]) {
    // A select shows its first option until changed, so that is its value.
    const raw =
      values[field.key] ??
      (field.input === 'select' ? (field.options?.[0] ?? '') : '')
    const text = field.input === 'secret' ? raw : raw.trim()
    const requiredEmptyAllowed = field.key === 'Password' && kind === 'identity'
    if (text === '' && field.input !== 'checkbox') {
      if (field.required && !requiredEmptyAllowed)
        errors[field.key] = `${field.label} is required`
      else if (requiredEmptyAllowed) document[field.key] = ''
      continue
    }
    if (field.key.startsWith('SubjectAltName.')) {
      altNames[field.key.slice('SubjectAltName.'.length)] = text
      continue
    }
    switch (field.input) {
      case 'text':
      case 'secret':
      case 'select':
        if (field.key === 'CAFingerprint') {
          const encoded = hexToBase64(text)
          if (encoded === null)
            errors[field.key] = 'Enter the fingerprint as hex'
          else document[field.key] = encoded
        } else if (field.key === 'Key Usage') {
          document[field.key] = Number(text)
        } else if (
          (field.key === 'URL' || field.key === 'DirectoryURL') &&
          !/^https?:\/\/[^\s/]+/u.test(text)
        ) {
          errors[field.key] = 'Enter an http or https URL'
        } else document[field.key] = text
        break
      case 'integer':
        if (!/^\d{1,9}$/u.test(text)) errors[field.key] = 'Enter a whole number'
        else document[field.key] = Number(text)
        break
      case 'checkbox':
        if (text === 'true') document[field.key] = true
        else if (field.required) document[field.key] = false
        break
      case 'lines':
        if (field.key === 'Subject') {
          const subject = parseSubject(text)
          if (subject === null) errors[field.key] = subjectHelp
          else document[field.key] = subject
        } else {
          document[field.key] = text
            .split('\n')
            .map((line) => line.trim())
            .filter((line) => line !== '')
        }
        break
      case 'file':
        if (!base64Pattern.test(text) || text.length % 4 !== 0)
          errors[field.key] = 'Choose a PKCS#12 file'
        else document[field.key] = text
        break
    }
  }
  if (Object.keys(altNames).length > 0) document.SubjectAltName = altNames
  if (Object.keys(errors).length > 0) return { ok: false, errors }
  return {
    ok: true,
    contentType: 'application/json',
    bytes: new TextEncoder().encode(JSON.stringify(document)),
  }
}
