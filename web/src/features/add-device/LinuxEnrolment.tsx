import { useEffect, useState } from 'react'
import { Link, useLocation } from 'react-router'
import { Button, Input, NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Panel, Timestamp, validateUUIDIdentifier } from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorIsPermission,
} from '../../lib/console-api-error'
import { consoleHref } from '../../lib/console-links'
import { DocumentationLink } from '../../components/documentation-link'
import { operatorGuideHref } from '../../lib/runbook-links'
import {
  AuthorisationGroupPicker,
  parseMintResponse,
  parsePreauthorisationPage,
  preauthorisationListPath,
  requestPreauthorisation,
  type Preauthorisation,
} from '../access/PreauthorisationsPanel'

// renovate: datasource=github-releases depName=m7kni/brewmdm-linux-agent
const linuxReleaseTag = 'v0.1.8'
const releases = 'https://github.com/m7kni/brewmdm-linux-agent/releases'

type Distribution = 'ubuntu' | 'fedora'
type Token = {
  readonly id: string
  readonly capability: string
  readonly expiresAt: string
  readonly group: string
}
const statusText = {
  active: 'Waiting for the machine. Paste the token at the hidden prompt.',
  reserved: 'Enrolment in progress. Let the agent finish before trying again.',
  consumed:
    'Token used. Confirm the machine appears in All devices and check its first report.',
  expired: 'Token expired. Start again to issue a new one.',
  revoked: 'Token revoked. Start again if the machine should still join.',
  unknown:
    'Could not check the token. Check status again before issuing another.',
}

function commands(distribution: Distribution, address: string) {
  // Only a canonical HTTPS origin can become a shell argument. A deployment
  // may serve agents and the console on different hosts.
  if (!/^https:\/\/[a-z0-9.-]+(:[0-9]+)?$/.test(address)) return ''
  try {
    const url = new URL(address)
    if (url.origin !== address || url.port === '0') return ''
  } catch {
    return ''
  }
  const ubuntu = distribution === 'ubuntu'
  const version = linuxReleaseTag.slice(1)
  const pkg = ubuntu
    ? `brewmdm_${version}_$(dpkg --print-architecture).deb`
    : `brewmdm-${version}-1.$(uname -m).rpm`
  return `(
  set -euo pipefail
  pkg="${pkg}"
  release=${releases}/download/${linuxReleaseTag}
  work=$(mktemp -d)
  trap 'rm -f "$work/$pkg" "$work/SHA256SUMS"; rmdir "$work"' EXIT
  cd "$work"
  curl -fLSsO "$release/$pkg"
  curl -fLSsO "$release/SHA256SUMS"
  awk -v file="$pkg" '$2 == file' SHA256SUMS | sha256sum -c -
  gh attestation verify "$pkg" --repo m7kni/brewmdm-linux-agent --signer-workflow m7kni/brewmdm-linux-agent/.github/workflows/ci.yml
  sudo ${ubuntu ? 'apt' : 'dnf'} install "./$pkg"
  sudo -v
  systemd-ask-password --timeout=0 'Linux enrolment token:' | sudo -n brewmdm enrol --server ${address}
  sudo brewmdm status
)`
}

async function readState(token: Token): Promise<Preauthorisation['state']> {
  let cursor: string | null = null
  const seen = new Set<string>()
  do {
    if (cursor !== null) seen.add(cursor)
    const page = parsePreauthorisationPage(
      await requestPreauthorisation(
        preauthorisationListPath({
          targetGroupId: token.group,
          ...(cursor === null ? {} : { afterAuthorizationId: cursor }),
        }),
      ),
    )
    const item = page.items.find((row) => row.id === token.id)
    if (item && item.platform === 'linux' && item.targetGroupId === token.group)
      return item.state
    cursor = page.nextAuthorizationId
  } while (cursor !== null && !seen.has(cursor))
  throw new Error('The token was not found.')
}

function IssuedToken({
  token,
  onReset,
}: {
  readonly token: Token
  readonly onReset: () => void
}) {
  const [state, setState] = useState<keyof typeof statusText>('active')
  const [checking, setChecking] = useState(false)
  const [notice, setNotice] = useState('')
  useEffect(() => {
    const timer = window.setTimeout(
      () => setState((current) => (current === 'active' ? 'expired' : current)),
      Math.max(0, Date.parse(token.expiresAt) - Date.now()),
    )
    return () => window.clearTimeout(timer)
  }, [token])
  async function check() {
    setChecking(true)
    setNotice('')
    try {
      const next = await readState(token)
      setState(
        next === 'active' && Date.parse(token.expiresAt) <= Date.now()
          ? 'expired'
          : next,
      )
    } catch {
      setState('unknown')
    } finally {
      setChecking(false)
    }
  }
  async function copy() {
    if (Date.parse(token.expiresAt) <= Date.now()) {
      setState('expired')
      return
    }
    try {
      await navigator.clipboard.writeText(token.capability)
      setNotice('Token copied. Clear the clipboard after use.')
    } catch {
      setNotice(
        'Allow clipboard access and try again. The token is available only on this page.',
      )
    }
  }
  return (
    <div className="add-device__step">
      <p role="status">{statusText[state]}</p>
      <p>
        Authorisation <code className="break-all">{token.id}</code> · Expiry{' '}
        <Timestamp value={{ kind: 'rfc3339', value: token.expiresAt }} />
      </p>
      <div className="flex flex-wrap gap-2">
        {state === 'active' ? (
          <Button type="button" disabled={checking} onClick={() => void copy()}>
            Copy token
          </Button>
        ) : null}
        <Button
          variant="outline"
          type="button"
          disabled={checking}
          onClick={() => void check()}
        >
          Check status
        </Button>
        {state === 'expired' || state === 'revoked' || state === 'consumed' ? (
          <Button type="button" variant="outline" onClick={onReset}>
            Start again
          </Button>
        ) : null}
      </div>
      {notice ? <p role="status">{notice}</p> : null}
      <p>
        <Link className="ui-inline-link" to={consoleHref('fleet')}>
          Check all devices
        </Link>
        . The token status alone cannot confirm a successful enrolment.
      </p>
    </div>
  )
}

function LinuxToken() {
  const { hasCapability, deviceGroupScoped, linuxEnrolmentDisabled } =
    useCapabilities()
  const [group, setGroup] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<'permission' | 'failed' | null>(null)
  const [token, setToken] = useState<Token | null>(null)
  if (!hasCapability('device.approve'))
    return (
      <p>
        You need permission to approve device enrolments to issue a Linux token.
      </p>
    )
  if (linuxEnrolmentDisabled)
    return (
      <p>
        Linux enrolment is not configured. Set{' '}
        <code>BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY</code> and{' '}
        <code>BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION</code> on the
        server and restart it. See{' '}
        <DocumentationLink
          href={operatorGuideHref('pre-authorised-enrolment-custody')}
        >
          Configure pre-authorised enrolment
        </DocumentationLink>
        .
      </p>
    )
  if (token)
    return (
      <IssuedToken
        token={token}
        onReset={() => {
          setGroup('')
          setToken(null)
        }}
      />
    )
  async function issue() {
    setBusy(true)
    setError(null)
    const expiresAt =
      new Date(Date.now() + 60 * 60_000).toISOString().slice(0, 19) + 'Z'
    const terms = {
      platform: 'linux',
      targetGroupId: group,
      maximumUses: 1,
      endpointUpdateVariant: 'production',
      expiresAt,
    }
    try {
      const response = await requestPreauthorisation(
        preauthorisationListPath({}),
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ...terms, count: 1, placement: null }),
        },
      )
      const [item] = parseMintResponse(response, 1).authorizations
      const expected = { ...terms, state: 'active' }
      if (
        !item ||
        Object.entries(expected).some(
          ([key, value]) => Reflect.get(item, key) !== value,
        )
      )
        throw new Error('Unexpected Linux authorisation')
      setToken({ id: item.id, capability: item.capability, expiresAt, group })
    } catch (cause) {
      setError(
        cause instanceof ConsoleAPIError && consoleAPIErrorIsPermission(cause)
          ? 'permission'
          : 'failed',
      )
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      <p>
        Choose the device group. The production token works once and expires in
        one hour. You can copy it only while this page stays open.
      </p>
      {hasCapability('device-groups.read') && !deviceGroupScoped ? (
        <AuthorisationGroupPicker
          selected={group}
          disabled={busy}
          onChange={({ id }) => setGroup(id)}
        />
      ) : (
        <label>
          Target group ID
          <Input
            disabled={busy}
            value={group}
            onChange={(event) => setGroup(event.target.value)}
          />
        </label>
      )}
      <div>
        <Button
          type="button"
          disabled={busy || validateUUIDIdentifier(group) !== null}
          onClick={() => void issue()}
        >
          Issue Linux token
        </Button>
      </div>
      {error ? (
        <p role="alert">
          {error === 'permission'
            ? 'Check that you are signed in and have permission to approve device enrolments.'
            : 'Could not confirm token creation. Check Pre-authorisations and revoke any unused token before trying again.'}
        </p>
      ) : null}
    </>
  )
}

export function LinuxEnrolment() {
  const { search } = useLocation()
  const [distribution, setDistribution] = useState<Distribution>('ubuntu')
  const [address, setAddress] = useState('')
  const [notice, setNotice] = useState('')
  const script = commands(distribution, address)
  const { hasCapability, linuxEnrolmentDisabled } = useCapabilities()
  async function copy() {
    try {
      await navigator.clipboard.writeText(script)
      setNotice('Commands copied. Run them in Bash on the machine.')
    } catch {
      setNotice('Copy the commands from the box above.')
    }
  }
  return (
    <Panel>
      <section className="add-device__panel" aria-labelledby="linux-heading">
        <h2 id="linux-heading">Enrol a Linux machine</h2>
        <p>
          <strong>Agent only.</strong> The agent reports Linux inventory.
        </p>
        {!hasCapability('device.approve') ? (
          <p role="status">
            Ask someone with device enrolment approval to issue the Linux token.
          </p>
        ) : linuxEnrolmentDisabled ? (
          <p role="status">
            The server needs a pre-authorisation key before it can enrol a Linux
            machine.
          </p>
        ) : (
          <p>
            You will need a single-use Linux enrolment token for this machine.
          </p>
        )}
        <p>
          The Linux agent reports inventory. Open the{' '}
          <a
            className="ui-inline-link"
            href={`${releases}/tag/${linuxReleaseTag}`}
          >
            {linuxReleaseTag} release
          </a>{' '}
          and check for all four packages, SHA256SUMS and GitHub attestations.
          Stop if either verification fails.
        </p>
        <h3>1. Install the agent</h3>
        <p>
          Use Bash, curl, a signed-in GitHub CLI and sudo on an x86-64 or ARM64
          machine with systemd. Run the commands and leave the hidden token
          prompt open.
        </p>
        <label htmlFor="linux-distribution">Distribution</label>
        <NativeSelect
          id="linux-distribution"
          value={distribution}
          onChange={(e) => {
            setDistribution(e.target.value as Distribution)
            setNotice('')
          }}
        >
          <NativeSelectOption value="ubuntu">
            Ubuntu 24.04 or 26.04
          </NativeSelectOption>
          <NativeSelectOption value="fedora">Fedora 44</NativeSelectOption>
        </NativeSelect>
        {distribution === 'fedora' ? (
          <p>
            Keep signature checks enabled. Install only if local policy permits
            an unsigned RPM.
          </p>
        ) : null}
        <label htmlFor="linux-address">Agent address</label>
        <Input
          id="linux-address"
          type="url"
          placeholder="https://agent.example.org"
          value={address}
          onChange={(e) => {
            setAddress(e.target.value)
            setNotice('')
          }}
          aria-describedby="linux-address-help"
        />
        <p id="linux-address-help">
          Use the trusted HTTPS address for agents in lower case, without a path
          or trailing slash. It may differ from this console.
        </p>
        {address && !script ? (
          <p role="alert">Enter a valid agent address.</p>
        ) : null}
        {script ? (
          <pre className="min-w-0 overflow-x-auto whitespace-pre-wrap break-all">
            {script}
          </pre>
        ) : null}
        <div>
          <Button
            type="button"
            disabled={!script}
            variant="outline"
            onClick={() => void copy()}
          >
            Copy commands
          </Button>
        </div>
        {notice ? <p role="status">{notice}</p> : null}
        <h3>2. Enrol with a single-use token</h3>
        <LinuxToken />
        {hasCapability('device.approve') && !linuxEnrolmentDisabled ? (
          <p>
            To check or revoke an unused token, open{' '}
            <Link
              className="ui-inline-link"
              to={consoleHref('enrolment-preauthorisations')}
              state={{ addDeviceSearch: search }}
            >
              Pre-authorisations
            </Link>
            . If you leave this page, you cannot copy the token again.
          </p>
        ) : null}
        <h3>3. Check the machine</h3>
        <p>
          Look for the host name in{' '}
          <Link to={consoleHref('fleet', undefined, { platform: 'linux' })}>
            All devices
          </Link>
          . Enrolment can succeed even if the first Homebrew report fails. If
          the machine already has an enrolment, including after a package
          reinstall, run <code>sudo brewmdm status</code> before trying again.
        </p>
        <p>
          To retire a machine, select it in All devices, choose Retire and
          confirm with Retire exact selection. Find it under Retired only.
          Revoke device ends access without marking it retired. Both leave the
          local enrolment in place. A new identity needs a fresh token.
        </p>
      </section>
    </Panel>
  )
}
