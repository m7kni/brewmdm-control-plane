const typePrefix = 'com.apple.configuration.account.'
const credentials = 'AuthenticationCredentialsAssetReference'
const identity = 'UserIdentityAssetReference'
const incoming = [
  'IncomingServer.HostName',
  'IncomingServer.Port',
  `IncomingServer.${credentials}`,
]
const outgoing = [
  'OutgoingServer.HostName',
  'OutgoingServer.Port',
  `OutgoingServer.${credentials}`,
]
const hostAccount = ['HostName', 'Port', credentials]

// Apple 27.3 account declaration notes. Matching compares values on
// the device, not the declaration or asset identifiers in the builder.
const matching: ReadonlyMap<string, readonly string[]> = new Map([
  ['caldav', hostAccount],
  ['carddav', hostAccount],
  ['exchange', [identity]],
  ['google', [identity]],
  ['ldap', hostAccount],
  ['mail', [identity, ...incoming, ...outgoing]],
  ['subscribed-calendar', ['CalendarURL', credentials]],
])

type Payload = Readonly<Record<string, unknown>>
type Risk = { readonly scope: string; readonly fields: readonly string[] }

function field(payload: Payload, path: string): unknown {
  const [parent, child] = path.split('.')
  if (parent === undefined) return undefined
  const value = payload[parent]
  return child === undefined
    ? value
    : value !== null && typeof value === 'object'
      ? (value as Payload)[child]
      : undefined
}

export function accountChangeRisks(
  type: string,
  before: Payload,
  after: Payload,
): Risk[] {
  if (!type.startsWith(typePrefix)) return []
  const kind = type.slice(typePrefix.length)
  const match = matching.get(kind)
  if (match === undefined) return []
  const changes: Risk[] = []
  const add = (scope: string, fields: readonly string[]) => {
    const edited = fields.filter(
      (path) => !Object.is(field(before, path), field(after, path)),
    )
    if (edited.length !== 0) changes.push({ scope, fields: edited })
  }
  if (kind === 'exchange') {
    const userName = [credentials]
    if (!before[credentials] || !after[credentials]) userName.push(identity)
    add('Exchange ActiveSync', ['HostName', ...userName])
    add('Exchange Web Services', [
      'HostName',
      'Port',
      'Path',
      'ExternalHostName',
      'ExternalPort',
      'External Path',
      ...userName,
    ])
    add('Graph', userName)
  } else if (kind === 'mail') {
    add('Mail on macOS and other platforms', incoming)
    add('Mail outside macOS', ['IncomingServer.ServerType', ...outgoing])
  } else {
    add('Account', match)
  }
  return changes
}

export function AccountChangeNote({
  type,
  before,
  after,
}: {
  readonly type: string
  readonly before?: Payload
  readonly after: Payload
}) {
  const kind = type.startsWith(typePrefix) ? type.slice(typePrefix.length) : ''
  const match = matching.get(kind)
  if (match === undefined) return null
  const risks =
    before === undefined ? [] : accountChangeRisks(type, before, after)
  return (
    <aside className="py-2">
      <h3>Account updates and profile transitions</h3>
      <p>Apple documents these account rules for the 27.3 release.</p>
      {risks.length > 0 && (
        <>
          <p>
            If these edits change the listed properties on the device, it
            recreates the account, discards local account data and reloads data
            from the server. For asset references, only a change to the
            underlying username or email address counts.
          </p>
          <ul>
            {risks.map(({ scope, fields }) => (
              <li key={scope}>
                {scope}: {fields.join(', ')}
              </li>
            ))}
          </ul>
        </>
      )}
      {kind === 'exchange' && (
        <p>
          List protocols in order of preference. The device uses the first
          protocol it supports. If you list Graph, every target must run 27.3 or
          later, even if Graph comes last. Use a separate declaration with EAS
          or EWS for older devices. For updates, Exchange uses the username from
          the credential asset, or the email address from the user identity
          asset if no credential asset is set. To match a profile account,
          Exchange uses the identity email address either way.
        </p>
      )}
      {kind === 'mail' && (
        <p>
          On macOS a change to IncomingServer.ServerType does not recreate an
          account and the account keeps its original type.
        </p>
      )}
      <p>
        If the significant properties stay the same on the device, it updates
        the account in place and preserves its data. The editor compares your
        edits with the saved declaration, not with what the device applied. A
        referenced asset can change the username or email address even when its
        reference is unchanged, so no warning does not guarantee an in-place
        update.
      </p>
      <p>
        For a transition from a profile, exactly one matching account of the
        same type installed by MDM lets the declaration take over in place and
        preserve the account data. With no match or more than one match, there
        is no takeover. Locally created accounts are not eligible, even if their
        settings match. Match fields: {match.join(', ')}. The device compares
        the username from credential assets and the email address from user
        identity assets, not the asset identifiers.
      </p>
      <p>
        This editor cannot tell which accounts match. Verify the takeover on the
        device before removing the profile. After a successful takeover,
        attempts to update the account through the profile fail and removing the
        old profile does not remove it.
      </p>
    </aside>
  )
}
