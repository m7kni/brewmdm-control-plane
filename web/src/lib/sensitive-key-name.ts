// Masking by key name, never by value. This mirrors the server's one masking
// list (internal/auditexport/sensitive_key_rules.json, embedded by
// internal/auditexport/sensitive_key.go); builder.test.mjs holds the lists
// below equal to it and checks the shared fixture. Edit the JSON first.
//
// A key is visible when its normalised name is in nonSecretKeys (an enum,
// URL or asset reference that only mentions a secret word), or its value has
// the kind listed in nonSecretByKind. Otherwise, it is masked if its normalised
// name is in exactSecretKeys or contains a sensitive fragment. Short words
// only count at the end: the last word, or last two joined, must appear in
// sensitiveTailWords, so pinIncluded and BackupSkipSys stay visible.
export const sensitiveFragments = [
  'secret',
  'token',
  'password',
  'credential',
  'privatekey',
  'ciphertext',
  'wrappedvalue',
  'authorization',
  'cookie',
  'passphrase',
  'passwd',
  'sharedkey',
] as const

export const sensitiveTailWords = [
  'pin',
  'pincode',
  'challenge',
  'psk',
  'wpapsk',
  'ppk',
  'pwd',
  'apikey',
  'accesskey',
] as const

export const exactSecretKeys = ['identity', 'additionalhttpheaders'] as const

export const nonSecretKeys = [
  'acceptcookies',
  'authenticationcredentialsassetreference',
  'authenticationtokenassetreference',
  'credentialassetreference',
  'credentialsassetreference',
  'credentialusemode',
  'newuserauthorizationmode',
  'oauthtokenrequesturl',
  'passwordcontentregex',
  'passwordencryption',
  'systemmodecredentialssource',
  'tokenrequesturl',
  'userauthorizationmode',
  'xauthpasswordencryption',
] as const

export const nonSecretByKind = {
  boolean: [
    'allowairprintcredentialsstorage',
    'allowpassword',
    'allowpasswordautofill',
    'allowpasswordchange',
    'allowpasswordproximityrequests',
    'allowpasswordsharing',
    'allowpasswordsync',
    'allowwebloginpasswordsync',
    'askforpassword',
    'cachedaccounts.askforsecuretokenauthbypass',
    'disableusingicloudpassword',
    'dontallowpasswordresetui',
    'enableauthorization',
    'forceairplayincomingrequestspairingpassword',
    'forceairplayoutgoingrequestspairingpassword',
    'forceitunesstorepasswordentry',
    'forcepin',
    'monitorcredentialscache',
    'onetimeuserpassword',
    'outgoingpasswordsameasincomingpassword',
    'overridepreviouspassword',
    'promptforcredentials',
    'promptusertoallowbootstraptokenforauthentication',
    'synclocalpassword',
    'systemmodeuseopendirectorycredentials',
  ],
  number: [
    'askforpassworddelay',
    'safariacceptcookies',
    'tokencard',
    'tokenremovalaction',
  ],
  array: ['credentialbundleidacl', 'safaripasswordautofilldomains'],
  object: [
    'accesskey',
    'authorizationgroups',
    'passwordcontentdescription',
    'tokentousermapping',
  ],
} as const

const nonSecretKeySet: ReadonlySet<string> = new Set(nonSecretKeys)
const nonSecretKindOf: ReadonlyMap<string, string> = new Map(
  Object.entries(nonSecretByKind).flatMap(([kind, names]) =>
    names.map((name): [string, string] => [name, kind]),
  ),
)
const exactSecretKeySet: ReadonlySet<string> = new Set(exactSecretKeys)

// Splits at non-alphanumerics, lower-to-upper camelCase boundaries and the end
// of an acronym ("maxPINAge" is max, PIN, Age), lower-cased.
export function keyWords(key: string): string[] {
  const words: string[] = []
  let current = ''
  const upper = (c: string) => c >= 'A' && c <= 'Z'
  const lower = (c: string) => c >= 'a' && c <= 'z'
  const digit = (c: string) => c >= '0' && c <= '9'
  const chars = Array.from(key)
  chars.forEach((c, index) => {
    if (!upper(c) && !lower(c) && !digit(c)) {
      if (current) words.push(current.toLowerCase())
      current = ''
      return
    }
    const previous = chars[index - 1]
    const next = chars[index + 1]
    if (current && previous !== undefined) {
      const lowerThenUpper = (lower(previous) || digit(previous)) && upper(c)
      const acronymEnd =
        upper(previous) && upper(c) && next !== undefined && lower(next)
      if (lowerThenUpper || acronymEnd) {
        words.push(current.toLowerCase())
        current = ''
      }
    }
    current += c
  })
  if (current) words.push(current.toLowerCase())
  return words
}

/** Normalises a key for masking rule lookups. */
export const normalizeKey = (key: string) =>
  key.replaceAll('_', '').replaceAll('-', '').toLowerCase()

// kind is the JSON kind of the member's value (undefined for a key on its
// own): a nonSecretByKind exemption holds only for its own kind. It reads the
// value's kind, never its content.
export function sensitiveKeyName(key: string, kind?: string): boolean {
  const normalized = normalizeKey(key)
  if (nonSecretKeySet.has(normalized)) return false
  const exempt = nonSecretKindOf.get(normalized)
  if (exempt !== undefined && (kind === undefined || kind === exempt))
    return false
  if (exactSecretKeySet.has(normalized)) return true
  if (sensitiveFragments.some((fragment) => normalized.includes(fragment)))
    return true
  const words = keyWords(key)
  const last = words.at(-1)
  if (last === undefined) return false
  const tail: readonly string[] = sensitiveTailWords
  if (tail.includes(last)) return true
  const previous = words.at(-2)
  return previous !== undefined && tail.includes(previous + last)
}
