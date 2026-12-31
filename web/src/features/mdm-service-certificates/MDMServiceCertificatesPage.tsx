import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Badge,
  Button,
  CreateDialog,
  ErrorState,
  FactList,
  Field,
  FilterBar,
  ListPage,
  Panel,
  Skeleton,
  Table,
  Timestamp,
  type TableSort,
} from '../../components'
import { DocumentationLink } from '../../components/documentation-link'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { accessLost } from '../../lib/use-live-page'
import { BuiltInCAPanel, builtInCAAnchor } from './BuiltInCAPanel'
import {
  checklistOptions,
  loadGroupDirectory,
  type GroupDirectory,
} from '../library-assignments/group-directory'
import {
  deliverServiceCertificate,
  deviceTemplateParameter,
  recordServiceCertificateRevocation,
  listServiceCertificates,
  saveServiceCertificate,
  soleManagementRouteBoundary,
  userChannelEnrolmentParameter,
  userChannelParameter,
  type ACMEKeyType,
  type DeliveryChannel,
  type DeliveryState,
  type IssuerProtocol,
  type ServiceCertificateDelivery,
  type ServiceCertificateInput,
  type ServiceCertificateSettings,
  type ServiceCertificateSummary,
  type SubjectAttribute,
} from './service-certificates-api'

// A field is masked by its key name, never by what was typed into it.
const maskedKeyName = /challenge|secret|password|passphrase|token/iu
export function inputTypeFor(key: string): 'password' | 'text' {
  return maskedKeyName.test(key) ? 'password' : 'text'
}

export const recoveryBoundaryName = 'Recovery boundary: sole management route'
export const recoveryBoundaryText =
  'This Wi-Fi network is the device’s only route to MDM. Renewal replaces the profile in place and keeps the current certificate until the device accepts the new one, but if the device fails to apply the replacement it can lose MDM contact and need hands-on recovery on site.'

export const stateLabels: Record<DeliveryState, string> = {
  'install-pending': 'Install pending',
  installed: 'Installed',
  'install-failed': 'Install failed',
  'renewal-due': 'Renewal due',
  'renewal-pending': 'Renewal pending',
  'renewal-failed': 'Renewal failed, current certificate kept and retried',
  'issuer-unavailable': 'Issuer unavailable',
  expired: 'Expired',
  revoked: 'Revoked',
  'awaiting-install': 'Awaiting install',
  'waiting-for-channel': 'Waiting for a user channel',
  'withdrawal-pending': 'Removal pending',
  'withdrawal-failed': 'Removal failed',
  withdrawn: 'Withdrawn',
  'withdrawal-held': 'Removal held',
}

// stateActions says what happens next and what the Owner does about it.
export const stateActions: Record<DeliveryState, string> = {
  'install-pending':
    'Waiting for the device to connect and install the profile.',
  installed: '',
  'install-failed':
    'The device did not install the profile. Fix the cause, then queue the delivery again.',
  'renewal-due': 'Renewal is queued automatically on the next sweep.',
  'renewal-pending':
    'Waiting for the device. The current certificate stays in service.',
  'renewal-failed':
    'The device refused the renewal. The current certificate stays in service and renewal is retried automatically.',
  'issuer-unavailable':
    'The device could not get a certificate from your CA: it was unreachable or its answer was unusable. Check that the CA URL is reachable from the device’s network and that the CA is running. An installed certificate stays in service and renewal is retried automatically; a first install needs to be queued again.',
  revoked:
    'You recorded that your CA revoked this certificate, so services that check revocation refuse it. It is not renewed automatically. Queue the delivery again to issue a new one.',
  expired:
    'The certificate has expired, so Wi-Fi and VPN that use it no longer authenticate. Fix the cause, then queue the delivery again. A device whose only management route was this Wi-Fi needs hands-on recovery.',
  'awaiting-install': 'The next sweep checks this group member for delivery.',
  'waiting-for-channel':
    'Group delivery on the user channel needs exactly one active Mac user channel.',
  'withdrawal-pending': 'Waiting for the device to remove the profile.',
  'withdrawal-failed': 'The removal was not acknowledged.',
  withdrawn: '',
  'withdrawal-held':
    'The profile is kept because it is the device’s only route to management.',
}

// stateActionFor is the action line for one delivery. After a revocation
// nothing is retried automatically, so a failure there says to queue again,
// with the cause its state names.
export const revokedIssuerFailureAction =
  'Your CA revoked the certificate in service, and the new delivery failed because the device could not get a certificate from your CA. Check that the CA URL is reachable from the device’s network and that the CA is running, then queue the delivery again. Nothing is retried automatically.'

export const revokedDeviceFailureAction =
  'Your CA revoked the certificate in service, and the device refused the new delivery. Check the error in the device’s command result for this delivery, fix the cause, then queue the delivery again. Nothing is retried automatically.'

export function stateActionFor(delivery: ServiceCertificateDelivery): string {
  if (delivery.revokedAt !== undefined) {
    if (delivery.state === 'issuer-unavailable')
      return revokedIssuerFailureAction
    if (delivery.state === 'install-failed') return revokedDeviceFailureAction
  }
  if (delivery.nextRetryAt) {
    if (delivery.state === 'install-failed')
      return 'The device did not install the profile. The sweep will retry while it is in scope.'
    if (delivery.state === 'issuer-unavailable')
      return 'The device could not get a certificate from your CA. Check that the CA is running and the device can reach it. The sweep will retry.'
  }
  return stateActions[delivery.state]
}

export const channelText =
  'Device channel of Mac, iPhone and iPad device enrolments. Never User Enrollment.'

export const userChannelText =
  'User channel of a Mac device enrolment: the identity goes into the signed-in user’s keychain, for user-based Wi-Fi, VPN or S/MIME. Never User Enrollment, an iPhone or an iPad.'

export function channelTextFor(channel: DeliveryChannel): string {
  return channel === 'user' ? userChannelText : channelText
}

const issuerChoiceLabels = {
  'external-scep': 'External SCEP',
  'external-acme': 'External ACME',
  'built-in-scep': 'Built-in SCEP',
  'built-in-acme': 'Built-in ACME',
} as const

type IssuerChoice = keyof typeof issuerChoiceLabels

const issuerChoiceHints: Record<IssuerChoice, string> = {
  'external-scep': 'The device presents your challenge to the SCEP server.',
  'external-acme':
    'The device presents your client identifier to the ACME server.',
  'built-in-scep':
    'Activate the built-in CA first. BrewMDM supplies a one-time SCEP challenge for each delivery.',
  'built-in-acme':
    'Activate the built-in CA first. BrewMDM supplies a per-delivery client identifier and verifies Apple’s attestation before issuing the certificate.',
}

function issuerChoiceFor(
  builtIn: boolean,
  issuer: IssuerProtocol,
): IssuerChoice {
  return `${builtIn ? 'built-in' : 'external'}-${issuer}`
}

function changeIssuer(draft: Draft, choice: IssuerChoice): Partial<Draft> {
  const builtIn = choice === 'built-in-scep' || choice === 'built-in-acme'
  const issuer =
    choice === 'external-acme' || choice === 'built-in-acme' ? 'acme' : 'scep'
  const attested = choice === 'built-in-acme'
  const changesAuthority = builtIn !== draft.builtIn
  const acmeKeyType =
    changesAuthority || builtIn ? 'ECSECPrimeRandom' : draft.acmeKeyType
  return {
    builtIn,
    issuer,
    acmeKeyType,
    keySize:
      issuer === 'acme' && acmeKeyType === 'ECSECPrimeRandom' ? '256' : '2048',
    ...(draft.builtIn && draft.issuer === 'acme' && !attested
      ? { keyUsage: '5' }
      : {}),
    ...(changesAuthority
      ? {
          channel: 'device',
          challenge: '',
          issuerOwner: '',
          caUrl: '',
          recoveryBoundaryAcknowledged: false,
        }
      : {}),
    ...(builtIn || changesAuthority
      ? { hardwareBound: attested, attest: attested, extendedKeyUsage: '' }
      : {}),
    ...(attested ? { keyUsage: '1' } : {}),
  }
}

// acmeKeyText states the ACME key a configuration requests.
export function acmeKeyText(
  acme: NonNullable<ServiceCertificateSettings['acme']>,
  keySize: number,
): string {
  const key =
    acme.keyType === 'RSA'
      ? `${keySize}-bit RSA`
      : `P-${keySize} elliptic curve`
  return [
    key,
    acme.hardwareBound ? 'hardware-bound in the Secure Enclave' : '',
    acme.attest ? 'attested' : '',
    acme.extendedKeyUsage?.length
      ? `extended key usage ${acme.extendedKeyUsage.join(', ')}`
      : '',
  ]
    .filter(Boolean)
    .join(', ')
}

// keySizeOptions are the key sizes Apple admits for the protocol and key:
// SCEP RSA 2048 or 4096; ACME RSA a multiple of 8 (offered in common steps);
// ACME EC one of Apple's curves, only 256 or 384 when hardware-bound.
export function keySizeOptions(draft: Draft): readonly string[] {
  if (draft.issuer !== 'acme') return ['2048', '4096']
  if (draft.acmeKeyType === 'RSA') return ['2048', '3072', '4096']
  return draft.hardwareBound ? ['256', '384'] : ['256', '384', '521']
}

export const keyUsageLabels: Record<number, string> = {
  1: 'Signing',
  4: 'Encryption',
  5: 'Signing and encryption',
}

export interface Draft {
  readonly slug: string
  readonly displayName: string
  readonly builtIn: boolean
  readonly issuerOwner: string
  readonly caUrl: string
  readonly challenge: string
  readonly commonName: string
  readonly organisation: string
  readonly organisationalUnit: string
  readonly dnsName: string
  readonly rfc822Name: string
  readonly uniformResourceIdentifier: string
  readonly ntPrincipalName: string
  readonly keySize: string
  readonly keyUsage: string
  readonly validityDays: string
  readonly renewalWindowDays: string
  // One or more PEM certificates, converted to base64 DER when saved.
  readonly trustAnchorsPem: string
  readonly wifiEnabled: boolean
  readonly ssid: string
  // Comma-separated accepted server names.
  readonly trustedServerNames: string
  readonly hidden: boolean
  readonly autoJoin: boolean
  readonly vpnEnabled: boolean
  readonly vpnName: string
  readonly remoteAddress: string
  readonly remoteIdentifier: string
  readonly localIdentifier: string
  readonly soleManagementRoute: boolean
  readonly recoveryBoundaryAcknowledged: boolean
  readonly channel: DeliveryChannel
  readonly issuer: IssuerProtocol
  readonly acmeKeyType: ACMEKeyType
  readonly hardwareBound: boolean
  readonly attest: boolean
  // Comma-separated extended key usage OIDs.
  readonly extendedKeyUsage: string
  // The stored subject, in order, so attributes the form does not manage
  // survive an edit of anything else.
  readonly storedSubject: readonly SubjectAttribute[]
  // The revision being edited, or null for a new configuration.
  readonly stored: ServiceCertificateSettings | null
}

const managedSubject = {
  CN: 'commonName',
  O: 'organisation',
  OU: 'organisationalUnit',
} as const

// subjectFrom keeps the stored order and every attribute the form does not
// manage; the first CN, O and OU take the form's values (dropped when cleared),
// and a managed type the stored subject lacks is appended.
export function subjectFrom(draft: Draft): SubjectAttribute[] {
  const placed = new Set<string>()
  const subject: SubjectAttribute[] = []
  for (const item of draft.storedSubject) {
    const field = managedSubject[item.type as keyof typeof managedSubject]
    if (field === undefined || placed.has(item.type)) {
      subject.push(item)
      continue
    }
    placed.add(item.type)
    if (draft[field] !== '')
      subject.push({ type: item.type, value: draft[field] })
  }
  for (const [type, field] of Object.entries(managedSubject)) {
    if (!placed.has(type) && draft[field] !== '')
      subject.push({ type, value: draft[field] })
  }
  return subject
}

export function emptyDraft(): Draft {
  return {
    slug: '',
    displayName: '',
    builtIn: false,
    issuerOwner: '',
    caUrl: '',
    challenge: '',
    commonName: '',
    organisation: '',
    organisationalUnit: '',
    dnsName: '',
    rfc822Name: '',
    uniformResourceIdentifier: '',
    ntPrincipalName: '',
    keySize: '2048',
    keyUsage: '5',
    validityDays: '',
    renewalWindowDays: '',
    trustAnchorsPem: '',
    wifiEnabled: false,
    ssid: '',
    trustedServerNames: '',
    hidden: false,
    autoJoin: true,
    vpnEnabled: false,
    vpnName: '',
    remoteAddress: '',
    remoteIdentifier: '',
    localIdentifier: '',
    soleManagementRoute: false,
    recoveryBoundaryAcknowledged: false,
    channel: 'device',
    issuer: 'scep',
    acmeKeyType: 'ECSECPrimeRandom',
    hardwareBound: false,
    attest: false,
    extendedKeyUsage: '',
    storedSubject: [],
    stored: null,
  }
}

// draftFrom fills the form from a stored revision. The challenge is never
// prefilled: it is not readable, and leaving it blank keeps the current one.
export function draftFrom(summary: ServiceCertificateSummary): Draft {
  const subject = (type: string) =>
    summary.settings.subject.find((item) => item.type === type)?.value ?? ''
  const { wifi, vpn } = summary.settings
  return {
    ...emptyDraft(),
    slug: summary.slug,
    displayName: summary.settings.displayName,
    builtIn: summary.settings.builtIn ?? false,
    issuerOwner: summary.settings.issuerOwner ?? '',
    caUrl: summary.settings.caUrl,
    commonName: subject('CN'),
    organisation: subject('O'),
    organisationalUnit: subject('OU'),
    dnsName: summary.settings.subjectAltName.dnsName ?? '',
    rfc822Name: summary.settings.subjectAltName.rfc822Name ?? '',
    uniformResourceIdentifier:
      summary.settings.subjectAltName.uniformResourceIdentifier ?? '',
    ntPrincipalName: summary.settings.subjectAltName.ntPrincipalName ?? '',
    keySize: String(summary.settings.keySize),
    keyUsage: String(summary.settings.keyUsage),
    validityDays: String(summary.settings.validityDays),
    renewalWindowDays: String(summary.settings.renewalWindowDays),
    trustAnchorsPem: (summary.settings.trustAnchors ?? [])
      .map(pemFrom)
      .join('\n'),
    wifiEnabled: wifi !== undefined,
    ssid: wifi?.ssid ?? '',
    trustedServerNames: (wifi?.trustedServerNames ?? []).join(', '),
    hidden: wifi?.hidden ?? false,
    autoJoin: wifi?.autoJoin ?? true,
    vpnEnabled: vpn !== undefined,
    vpnName: vpn?.name ?? '',
    remoteAddress: vpn?.remoteAddress ?? '',
    remoteIdentifier: vpn?.remoteIdentifier ?? '',
    localIdentifier: vpn?.localIdentifier ?? '',
    soleManagementRoute: summary.settings.soleManagementRoute,
    recoveryBoundaryAcknowledged: false,
    channel: summary.channel,
    issuer: summary.settings.issuer ?? 'scep',
    acmeKeyType: summary.settings.acme?.keyType ?? 'ECSECPrimeRandom',
    hardwareBound: summary.settings.acme?.hardwareBound ?? false,
    attest: summary.settings.acme?.attest ?? false,
    extendedKeyUsage: (summary.settings.acme?.extendedKeyUsage ?? []).join(
      ', ',
    ),
    storedSubject: summary.settings.subject,
    stored: summary.settings,
  }
}

const pemBlock =
  /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/gu

// pemFrom wraps one stored base64 DER certificate as PEM for editing.
export function pemFrom(base64: string): string {
  const lines = base64.match(/.{1,64}/gu) ?? []
  return [
    '-----BEGIN CERTIFICATE-----',
    ...lines,
    '-----END CERTIFICATE-----',
  ].join('\n')
}

// trustAnchorsFrom turns the pasted PEM into base64 DER bodies. Text outside
// a certificate block is sent as it is, so the server refuses it rather than
// the form dropping it silently.
export function trustAnchorsFrom(pem: string): string[] {
  const anchors: string[] = []
  for (const match of pem.matchAll(pemBlock))
    anchors.push((match[1] ?? '').replace(/\s+/gu, ''))
  const leftover = pem.replace(pemBlock, '').replace(/\s+/gu, '')
  if (leftover !== '') anchors.push(leftover)
  return anchors
}

export function serverNamesFrom(value: string): string[] {
  return value
    .split(/[\s,]+/u)
    .map((name) => name.trim())
    .filter((name) => name !== '')
}

// narrows mirrors the server: trust is pinned where there was none, or an
// entry the stored revision trusted is gone. Adding to a non-empty set only
// widens it (the staged first step of a replacement).
function narrows(
  stored: readonly string[],
  next: readonly string[],
  same: (a: string, b: string) => boolean,
): boolean {
  if (stored.length === 0) return next.length > 0
  return stored.some((kept) => !next.some((entry) => same(kept, entry)))
}

// leavesRecoveryBoundary mirrors the server rule, which stops a change from
// silently cutting a Mac off from its only way back to the server: the stored
// revision declared its Wi-Fi the only management route and the draft drops
// the Wi-Fi, changes the SSID, clears the declaration or narrows the server
// trust on that network.
export function leavesRecoveryBoundary(draft: Draft): boolean {
  const stored = draft.stored
  if (stored === null || !stored.soleManagementRoute) return false
  if (
    !draft.wifiEnabled ||
    stored.wifi === undefined ||
    draft.ssid !== stored.wifi.ssid ||
    !draft.soleManagementRoute
  )
    return true
  return (
    narrows(
      stored.trustAnchors ?? [],
      trustAnchorsFrom(draft.trustAnchorsPem),
      (a, b) => a === b,
    ) ||
    narrows(
      stored.wifi.trustedServerNames ?? [],
      serverNamesFrom(draft.trustedServerNames),
      (a, b) => a.toLowerCase() === b.toLowerCase(),
    )
  )
}

// acknowledgementRequired: the draft declares the boundary or leaves one.
export function acknowledgementRequired(draft: Draft): boolean {
  return (
    (draft.channel === 'device' &&
      draft.wifiEnabled &&
      draft.soleManagementRoute) ||
    leavesRecoveryBoundary(draft)
  )
}

export const leavingBoundaryText =
  'This change moves the device away from the Wi-Fi it relies on for MDM, or narrows the servers it trusts on that network. Delivering it can cut the device’s only route to MDM; renewal keeps re-installing the current revision until you deliver this one.'

function number(value: string): number {
  return /^[0-9]+$/u.test(value) ? Number(value) : Number.NaN
}

// inputFrom builds the save body. Nothing is judged here beyond shape; the
// server decides validity against its limits file.
export function inputFrom(draft: Draft): ServiceCertificateInput {
  const subject = subjectFrom(draft)
  const trustAnchors = trustAnchorsFrom(draft.trustAnchorsPem)
  const trustedServerNames = serverNamesFrom(draft.trustedServerNames)
  const subjectAltName = Object.fromEntries(
    (
      [
        ['dnsName', draft.dnsName],
        ['rfc822Name', draft.rfc822Name],
        ['uniformResourceIdentifier', draft.uniformResourceIdentifier],
        ['ntPrincipalName', draft.ntPrincipalName],
      ] as const
    ).filter(([, value]) => value !== ''),
  )
  return {
    displayName: draft.displayName,
    ...(draft.builtIn ? { builtIn: true } : {}),
    issuerOwner: draft.builtIn ? 'BrewMDM' : draft.issuerOwner,
    caUrl: draft.builtIn ? '' : draft.caUrl,
    ...(draft.builtIn || draft.challenge === ''
      ? {}
      : { challenge: draft.challenge }),
    subject,
    subjectAltName,
    keySize: number(draft.keySize),
    keyUsage: number(draft.keyUsage),
    validityDays: number(draft.validityDays),
    renewalWindowDays: number(draft.renewalWindowDays),
    ...(trustAnchors.length > 0 ? { trustAnchors } : {}),
    ...(draft.wifiEnabled
      ? {
          wifi: {
            ssid: draft.ssid,
            hidden: draft.hidden,
            autoJoin: draft.autoJoin,
            ...(trustedServerNames.length > 0 ? { trustedServerNames } : {}),
          },
        }
      : {}),
    ...(draft.vpnEnabled
      ? {
          vpn: {
            name: draft.vpnName,
            remoteAddress: draft.remoteAddress,
            remoteIdentifier: draft.remoteIdentifier,
            localIdentifier: draft.localIdentifier,
          },
        }
      : {}),
    // Only a device-channel Wi-Fi can carry management.
    soleManagementRoute:
      draft.channel === 'device' &&
      draft.wifiEnabled &&
      draft.soleManagementRoute,
    channel: draft.channel,
    issuer: draft.issuer,
    ...(draft.issuer === 'acme'
      ? {
          acme: {
            keyType: draft.acmeKeyType,
            hardwareBound: draft.hardwareBound,
            // Attestation needs a hardware-bound key: never sent without one.
            attest: draft.hardwareBound && draft.attest,
            ...(serverNamesFrom(draft.extendedKeyUsage).length > 0
              ? { extendedKeyUsage: serverNamesFrom(draft.extendedKeyUsage) }
              : {}),
          },
        }
      : {}),
    // Sent explicitly: true only when the Owner ticked it for a change that
    // needs it. A save that needs it and lacks it is stopped before sending.
    recoveryBoundaryAcknowledged:
      acknowledgementRequired(draft) && draft.recoveryBoundaryAcknowledged,
  }
}

export const unreportedTemplateText =
  'This device does not report a value the templates name, such as its serial number or hardware UDID, or the user’s short name or email address. Change the templates or choose another device.'

export const noUserChannelText =
  'This Mac has no user channel: no user has signed in with MDM enabled. Ask the user to sign in, or deliver a device-channel configuration instead.'

export const ambiguousUserChannelText =
  'This Mac has more than one user channel. Enter the user-channel enrolment ID of the user to deliver to.'

// deliveryErrorMessage names the delivery refusals the server explains by
// parameter: the device does not report a templated value, or the Mac has no
// user channel or several.
export function deliveryErrorMessage(caught: unknown): string {
  if (
    caught instanceof ConsoleAPIError &&
    caught.cause.kind === 'http-status'
  ) {
    if (caught.cause.parameter === deviceTemplateParameter)
      return unreportedTemplateText
    if (caught.cause.parameter === userChannelParameter)
      return noUserChannelText
    if (caught.cause.parameter === userChannelEnrolmentParameter)
      return ambiguousUserChannelText
  }
  return errorMessage(caught, 'The delivery could not be queued.')
}

function errorMessage(caught: unknown, fallback: string): string {
  return caught instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(caught)
    : fallback
}

type ListState =
  | { readonly kind: 'loading' }
  | {
      readonly kind: 'failed'
      readonly message: string
      readonly items?: readonly ServiceCertificateSummary[]
    }
  | {
      readonly kind: 'ready'
      readonly items: readonly ServiceCertificateSummary[]
    }

function TextField(props: {
  readonly id: string
  readonly label: string
  readonly name: keyof Draft
  readonly draft: Draft
  readonly hint?: string
  readonly onChange: (change: Partial<Draft>) => void
}) {
  const type = inputTypeFor(props.name)
  return (
    <Field id={props.id} label={props.label} hint={props.hint}>
      <input
        type={type}
        name={props.name}
        autoComplete={type === 'password' ? 'new-password' : 'off'}
        spellCheck={false}
        value={String(props.draft[props.name])}
        onChange={(event) =>
          props.onChange({ [props.name]: event.currentTarget.value })
        }
      />
    </Field>
  )
}

function Checkbox(props: {
  readonly label: string
  readonly checked: boolean
  readonly onChange: (checked: boolean) => void
}) {
  return (
    <label>
      <input
        type="checkbox"
        checked={props.checked}
        onChange={(event) => props.onChange(event.currentTarget.checked)}
      />{' '}
      {props.label}
    </label>
  )
}

function DeliveryForm(props: {
  readonly slug: string
  readonly channel: DeliveryChannel
  readonly deliveries: readonly ServiceCertificateDelivery[]
  readonly onQueued: () => Promise<void>
}) {
  const [enrolmentId, setEnrolmentId] = useState('')
  const [acknowledged, setAcknowledged] = useState(false)
  const needsAcknowledgement = props.deliveries.some(
    (delivery) =>
      delivery.enrolmentId === enrolmentId.trim() &&
      delivery.acknowledgementRequired === true,
  )
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  return (
    <form
      aria-label={`Deliver ${props.slug}`}
      autoComplete="off"
      onSubmit={(event) => {
        event.preventDefault()
        setError('')
        setMessage('')
        if (needsAcknowledgement && !acknowledged) {
          setError('Acknowledge the recovery boundary before delivering.')
          return
        }
        setBusy(true)
        deliverServiceCertificate(
          props.slug,
          enrolmentId.trim(),
          needsAcknowledgement && acknowledged,
        )
          .then(async (delivery) => {
            setMessage(`Queued for ${delivery.enrolmentId}.`)
            setEnrolmentId('')
            setAcknowledged(false)
            await props.onQueued()
          })
          .catch((caught: unknown) => {
            setError(deliveryErrorMessage(caught))
          })
          .finally(() => setBusy(false))
      }}
    >
      <div className="ui-panel__actions">
        <Field
          id={`service-certificate-deliver-${props.slug}`}
          label="Device enrolment ID"
          hint={
            props.channel === 'user'
              ? 'A Mac device enrolment: the delivery goes to its user channel. On a Mac with several users, enter the user-channel enrolment ID. User Enrollment devices are refused.'
              : 'A Mac, iPhone or iPad device enrolment. User Enrollment devices are refused.'
          }
        >
          <input
            value={enrolmentId}
            spellCheck={false}
            onChange={(event) => {
              setEnrolmentId(event.currentTarget.value)
              setAcknowledged(false)
            }}
          />
        </Field>
        <Button type="submit" variant="secondary" disabled={busy}>
          Queue delivery
        </Button>
      </div>
      {needsAcknowledgement ? (
        <div role="note" data-testid="service-certificate-deliver-boundary">
          <Badge tone="warn" dot>
            {recoveryBoundaryName}
          </Badge>
          <p>{leavingBoundaryText}</p>
          <Checkbox
            label="I understand the recovery boundary for this delivery"
            checked={acknowledged}
            onChange={setAcknowledged}
          />
        </div>
      ) : null}
      {message ? <p role="status">{message}</p> : null}
      {error ? <p role="alert">{error}</p> : null}
    </form>
  )
}

// Issuance can precede or outlive the device's install acknowledgement.
export function revocable(delivery: ServiceCertificateDelivery): boolean {
  return (
    delivery.outstandingBuiltIn === true ||
    (delivery.installedAt !== undefined && delivery.revokedAt === undefined)
  )
}

export function revocationChoices(
  deliveries: readonly ServiceCertificateDelivery[],
) {
  const eligible = deliveries.filter(revocable)
  const counts = new Map<string, number>()
  for (const { deviceName } of eligible) {
    if (deviceName) counts.set(deviceName, (counts.get(deviceName) ?? 0) + 1)
  }
  return eligible.map(({ deviceName, enrolmentId, channel }) => ({
    id: enrolmentId,
    label:
      !deviceName || (counts.get(deviceName) ?? 0) > 1
        ? `${deviceName ?? 'Unnamed device'} (${channel} channel, ${enrolmentId})`
        : deviceName,
  }))
}

export const revocationText =
  'Record a revocation when your CA has revoked a device’s certificate. Nothing is sent to the device; automatic renewal of that certificate stops until you queue the delivery again.'

function RevocationForm(props: {
  readonly slug: string
  readonly deliveries: readonly ServiceCertificateDelivery[]
  readonly onRecorded: () => Promise<void>
}) {
  const [enrolmentId, setEnrolmentId] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const choices = revocationChoices(props.deliveries)
  const selected = choices.find(({ id }) => id === enrolmentId)
  return (
    <form
      aria-label={`Record revocation for ${props.slug}`}
      autoComplete="off"
      onSubmit={(event) => {
        event.preventDefault()
        setError('')
        setMessage('')
        if (!confirmed) {
          setError('Confirm the revocation.')
          return
        }
        if (!selected) return
        setBusy(true)
        recordServiceCertificateRevocation(props.slug, selected.id)
          .then(async () => {
            setMessage(`Revocation recorded for ${selected.label}.`)
            setEnrolmentId('')
            setConfirmed(false)
            await props.onRecorded()
          })
          .catch((caught: unknown) => {
            setError(
              errorMessage(caught, 'The revocation could not be recorded.'),
            )
          })
          .finally(() => setBusy(false))
      }}
    >
      <p>
        {revocationText} This also revokes all outstanding built-in certificates
        for the selected device and configuration, even if the device did not
        confirm installation.
      </p>
      <div className="ui-panel__actions">
        <Field
          id={`service-certificate-revoke-${props.slug}`}
          label="Device to revoke"
        >
          <NativeSelect
            value={selected?.id ?? ''}
            onChange={(event) => {
              setEnrolmentId(event.currentTarget.value)
              setConfirmed(false)
            }}
          >
            <option value="">Choose a device</option>
            {choices.map(({ id, label }) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </NativeSelect>
        </Field>
        <Button type="submit" variant="outline" disabled={busy || !selected}>
          Record revocation
        </Button>
      </div>
      <Checkbox
        label="Revoke built-in certificates and record any external CA revocation I have completed"
        checked={confirmed}
        onChange={setConfirmed}
      />
      {message ? <p role="status">{message}</p> : null}
      {error ? <p role="alert">{error}</p> : null}
    </form>
  )
}

function configurationAnchor(slug: string): string {
  return `service-certificate-config-${slug}`
}

function ChallengeStatus({ configured }: { readonly configured: boolean }) {
  return (
    <Badge tone={configured ? 'success' : 'neutral'} dot>
      {configured ? 'Set' : 'Not set'}
    </Badge>
  )
}

function ConfigurationTable({
  items,
  query,
  challengeStatus,
  editDisabled,
  onEdit,
}: {
  readonly items: readonly ServiceCertificateSummary[]
  readonly query: string
  readonly challengeStatus: string
  readonly editDisabled: boolean
  readonly onEdit: (summary: ServiceCertificateSummary) => void
}) {
  const [sort, setSort] = useState<TableSort<'name' | 'revision'>>({
    key: 'name',
    direction: 'ascending',
  })
  const term = query.trim().toLowerCase()
  const rows = items
    .filter(
      ({ challengeConfigured, settings, slug }) =>
        (challengeStatus === 'all' ||
          challengeConfigured === (challengeStatus === 'set')) &&
        [settings.displayName, slug].some((name) =>
          name.toLowerCase().includes(term),
        ),
    )
    .sort((left, right) => {
      const byName = left.settings.displayName.localeCompare(
        right.settings.displayName,
      )
      const byRevision =
        sort.key === 'revision' ? left.revision - right.revision : 0
      return (
        (byRevision || byName || left.slug.localeCompare(right.slug)) *
        (sort.direction === 'ascending' ? 1 : -1)
      )
    })
  return (
    <Table
      caption="Service certificate configurations"
      layout="cards"
      rows={rows}
      rowKey={(summary) => summary.id}
      sort={sort}
      onSortChange={setSort}
      empty={
        items.length === 0
          ? 'No service certificate is configured.'
          : 'No configurations match your filters.'
      }
      columns={[
        {
          key: 'settings',
          header: 'Name',
          sortKey: 'name',
          primary: true,
          render: ({ settings, slug }) => (
            <a href={`#${configurationAnchor(slug)}`}>
              {settings.displayName} ({slug})
            </a>
          ),
        },
        {
          key: 'revision',
          header: 'Revision',
          sortKey: 'revision',
          render: ({ revision }) => revision,
        },
        {
          key: 'challengeConfigured',
          header: 'Challenge',
          render: ({ challengeConfigured, settings }) =>
            settings.builtIn ? (
              'Per delivery'
            ) : (
              <ChallengeStatus configured={challengeConfigured} />
            ),
        },
        {
          key: 'deliveries',
          header: 'Deliveries',
          render: ({ deliveries }) => deliveries.length,
        },
        {
          key: 'slug',
          header: 'Actions',
          hideable: false,
          render: (summary) => (
            <Button
              variant="outline"
              size="sm"
              disabled={editDisabled}
              onClick={() => onEdit(summary)}
            >
              Edit<span className="sr-only"> {summary.slug}</span>
            </Button>
          ),
        },
      ]}
    />
  )
}

function latestInstallation(deliveries: readonly ServiceCertificateDelivery[]) {
  return deliveries
    .flatMap(({ installedAt }) =>
      installedAt === undefined ? [] : [installedAt],
    )
    .sort((left, right) => Date.parse(right) - Date.parse(left))[0]
}

function firstExpiry(deliveries: readonly ServiceCertificateDelivery[]) {
  return deliveries
    .flatMap(({ expiresAt }) => (expiresAt === undefined ? [] : [expiresAt]))
    .sort((left, right) => Date.parse(left) - Date.parse(right))[0]
}

function DeliveryTime({ value }: { readonly value?: string }) {
  return value === undefined ? (
    'Not recorded'
  ) : (
    <Timestamp value={{ kind: 'rfc3339', value }} />
  )
}

function ConfigurationPanel(props: {
  readonly summary: ServiceCertificateSummary
  readonly directory: GroupDirectory | undefined
  readonly onQueued: () => Promise<void>
  readonly canChange: boolean
}) {
  const { summary } = props
  const { settings } = summary
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">{summary.profileIdentifier}</p>
          <h2
            className="ui-panel__title"
            id={configurationAnchor(summary.slug)}
            tabIndex={-1}
          >
            {settings.displayName}
          </h2>
        </div>
      </header>
      {props.canChange ? null : (
        <p>
          Refresh this configuration before editing, delivering or revoking
          certificates.
        </p>
      )}
      <dl>
        <dt>Revision</dt>
        <dd>
          {summary.revision}, saved{' '}
          <Timestamp value={{ kind: 'rfc3339', value: summary.updatedAt }} />
        </dd>
        <dt>Affected service</dt>
        <dd>{channelTextFor(summary.channel)}</dd>
        <dt>Latest recorded installation</dt>
        <dd>
          <DeliveryTime value={latestInstallation(summary.deliveries)} />
        </dd>
        <dt>Earliest recorded expiry</dt>
        <dd>
          <DeliveryTime value={firstExpiry(summary.deliveries)} />
        </dd>
        <dt>Group assignment</dt>
        <dd>
          {summary.groupAssignment &&
          summary.groupAssignment.groupIds.length > 0
            ? `Revision ${summary.groupAssignment.revision} · ${summary.groupAssignment.groupIds.map((id) => props.directory?.groups.find((group) => group.id === id)?.name ?? `Unnamed group (${id})`).join(', ')}`
            : 'No groups assigned'}
        </dd>
        <dt>Issuer</dt>
        <dd>
          {settings.builtIn
            ? issuerChoiceLabels[
                issuerChoiceFor(true, settings.issuer ?? 'scep')
              ]
            : `${issuerChoiceLabels[issuerChoiceFor(false, settings.issuer ?? 'scep')]} CA operated by ${settings.issuerOwner ?? 'an owner not yet recorded'}`}
          .
        </dd>
        <dt>{settings.issuer === 'acme' ? 'ACME directory URL' : 'CA URL'}</dt>
        <dd>
          <code>{settings.caUrl}</code>
        </dd>
        {settings.acme ? (
          <>
            <dt>ACME key</dt>
            <dd>{acmeKeyText(settings.acme, settings.keySize)}</dd>
          </>
        ) : null}
        <dt>
          {settings.issuer === 'acme' ? 'Client identifier' : 'Challenge'}
        </dt>
        <dd>
          {settings.builtIn ? (
            'Per delivery'
          ) : (
            <ChallengeStatus configured={summary.challengeConfigured} />
          )}
        </dd>
        <dt>Subject</dt>
        <dd>
          {settings.subject
            .map((item) => `${item.type}=${item.value}`)
            .join(', ')}
        </dd>
        <dt>Subject alternative names</dt>
        <dd>
          {[
            ['DNS', settings.subjectAltName.dnsName],
            ['Email', settings.subjectAltName.rfc822Name],
            ['URI', settings.subjectAltName.uniformResourceIdentifier],
            ['NT principal', settings.subjectAltName.ntPrincipalName],
          ]
            .filter(([, value]) => value !== undefined)
            .map(([label, value]) => `${label}=${value}`)
            .join(', ') || 'None'}
        </dd>
        <dt>{settings.acme ? 'Key usage' : 'Key'}</dt>
        <dd>
          {settings.acme ? '' : `${settings.keySize}-bit RSA, `}
          {(
            keyUsageLabels[settings.keyUsage] ?? String(settings.keyUsage)
          ).toLowerCase()}
        </dd>
        <dt>Validity and renewal</dt>
        <dd>
          {settings.validityDays} days, renewed in place{' '}
          {settings.renewalWindowDays} days before expiry
        </dd>
        <dt>Trust</dt>
        <dd>
          {[
            settings.trustAnchors?.length
              ? `${settings.trustAnchors.length} trusted root certificate${settings.trustAnchors.length === 1 ? '' : 's'}`
              : '',
            settings.wifi?.trustedServerNames?.length
              ? `server names ${settings.wifi.trustedServerNames.join(', ')}`
              : '',
          ]
            .filter(Boolean)
            .join('; ') || 'No trusted roots or server names'}
        </dd>
        <dt>Uses the identity</dt>
        <dd>
          {[
            settings.wifi ? `Wi-Fi ${settings.wifi.ssid}` : '',
            settings.vpn ? `VPN ${settings.vpn.name}` : '',
          ]
            .filter(Boolean)
            .join(', ') || 'No network payloads'}
        </dd>
      </dl>
      {summary.recoveryBoundary === soleManagementRouteBoundary ? (
        <div role="note" data-testid="service-certificate-recovery-boundary">
          <Badge tone="warn" dot>
            {recoveryBoundaryName}
          </Badge>
          <p>{recoveryBoundaryText}</p>
        </div>
      ) : null}
      {summary.deliveries.length === 0 ? (
        <p>Not delivered to any device yet.</p>
      ) : (
        <table aria-label={`${summary.slug} deliveries`}>
          <thead>
            <tr>
              <th scope="col">Device</th>
              <th scope="col">State</th>
              <th scope="col">Generation</th>
              <th scope="col">Installed</th>
              <th scope="col">Renewal due</th>
              <th scope="col">Expires</th>
            </tr>
          </thead>
          <tbody>
            {summary.deliveries.map((delivery) => (
              <tr key={delivery.enrolmentId}>
                <td>
                  <strong>{delivery.deviceName ?? 'Unnamed device'}</strong>
                  <details>
                    <summary>Enrolment details</summary>
                    <code>{delivery.enrolmentId}</code>
                  </details>
                  {delivery.channel === 'user' ? (
                    <p>
                      User channel
                      {delivery.deviceEnrolmentId ? (
                        <>
                          {' '}
                          of <code>{delivery.deviceEnrolmentId}</code>
                        </>
                      ) : null}
                    </p>
                  ) : null}
                </td>
                <td>
                  {stateLabels[delivery.state]}
                  {delivery.observedAt ? (
                    <p>
                      MDM command outcome{' '}
                      <Timestamp
                        value={{ kind: 'rfc3339', value: delivery.observedAt }}
                      />
                    </p>
                  ) : null}
                  {stateActionFor(delivery) ? (
                    <p>{stateActionFor(delivery)}</p>
                  ) : null}
                  {delivery.revokedAt ? (
                    <p>
                      Revocation recorded{' '}
                      <Timestamp
                        value={{ kind: 'rfc3339', value: delivery.revokedAt }}
                      />
                    </p>
                  ) : null}
                  {delivery.nextRetryAt ? (
                    <p>
                      Next retry{' '}
                      <Timestamp
                        value={{ kind: 'rfc3339', value: delivery.nextRetryAt }}
                      />
                    </p>
                  ) : null}
                </td>
                <td>
                  {delivery.generation || 'Not queued'}
                  {delivery.installedRevision
                    ? ` (installed revision ${delivery.installedRevision})`
                    : ''}
                </td>
                <td>
                  {delivery.installedAt ? (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: delivery.installedAt }}
                    />
                  ) : (
                    '–'
                  )}
                </td>
                <td>
                  {delivery.renewalDueAt ? (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: delivery.renewalDueAt }}
                    />
                  ) : (
                    '–'
                  )}
                </td>
                <td>
                  {delivery.expiresAt ? (
                    <Timestamp
                      value={{ kind: 'rfc3339', value: delivery.expiresAt }}
                    />
                  ) : (
                    '–'
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {props.canChange ? (
        <>
          <DeliveryForm
            slug={summary.slug}
            channel={summary.channel}
            deliveries={summary.deliveries}
            onQueued={props.onQueued}
          />
          {summary.deliveries.some((delivery) => revocable(delivery)) ? (
            <RevocationForm
              slug={summary.slug}
              deliveries={summary.deliveries}
              onRecorded={props.onQueued}
            />
          ) : null}
        </>
      ) : null}
    </Panel>
  )
}

const certificateSteps = [
  'Purpose',
  'Subject and scope',
  'Advanced settings',
  'Review',
] as const

export function MDMServiceCertificatesPage() {
  const [list, setList] = useState<ListState>({ kind: 'loading' })
  const [query, setQuery] = useState('')
  const [challengeStatus, setChallengeStatus] = useState('all')
  const [draft, setDraft] = useState<Draft>(emptyDraft)
  const [editing, setEditing] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState('')
  // True from a stored save until the list is read again. A failed read clears
  // the list itself (Try again re-reads), so no stale row stays editable.
  const [refreshing, setRefreshing] = useState(false)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [step, setStep] = useState(0)
  const [openingDraft, setOpeningDraft] = useState(() =>
    JSON.stringify(emptyDraft()),
  )
  const stepHeading = useRef<HTMLHeadingElement>(null)
  const reviewing = step === certificateSteps.length - 1
  function goToStep(next: number) {
    setError('')
    setStep(next)
  }
  useEffect(() => {
    if (dialogOpen && step > 0) stepHeading.current?.focus()
  }, [dialogOpen, step])
  const [directory, setDirectory] = useState<GroupDirectory>()
  const [directoryFailed, setDirectoryFailed] = useState(false)
  const [groupIds, setGroupIds] = useState<readonly string[]>([])
  const [publish, setPublish] = useState(false)
  const issuerChoice = issuerChoiceFor(draft.builtIn, draft.issuer)
  const builtInACME = issuerChoice === 'built-in-acme'

  const loadGroups = useCallback(async () => {
    try {
      setDirectory(await loadGroupDirectory())
      setDirectoryFailed(false)
    } catch {
      setDirectoryFailed(true)
    }
  }, [])
  useEffect(() => {
    let active = true
    loadGroupDirectory()
      .then((groups) => {
        if (active) setDirectory(groups)
      })
      .catch(() => {
        if (active) setDirectoryFailed(true)
      })
    return () => {
      active = false
    }
  }, [])

  const load = useCallback(async () => {
    try {
      setList({ kind: 'ready', items: await listServiceCertificates() })
    } catch (caught) {
      setList((previous) => ({
        kind: 'failed',
        items:
          accessLost(caught) || previous.kind === 'loading'
            ? undefined
            : previous.items,
        message: errorMessage(
          caught,
          'Service certificate configurations could not be loaded.',
        ),
      }))
    }
  }, [])
  useEffect(() => {
    let active = true
    listServiceCertificates()
      .then((items) => {
        if (active) setList({ kind: 'ready', items })
      })
      .catch((caught: unknown) => {
        if (!active) return
        setList({
          kind: 'failed',
          message: errorMessage(
            caught,
            'Service certificate configurations could not be loaded.',
          ),
        })
      })
    return () => {
      active = false
    }
  }, [])

  // Any change to the networks clears an earlier acknowledgement, so it is
  // always given for the change actually saved.
  const update = (change: Partial<Draft>) =>
    setDraft((current) => ({
      ...current,
      ...change,
      ...('wifiEnabled' in change ||
      'ssid' in change ||
      'soleManagementRoute' in change ||
      'trustAnchorsPem' in change ||
      'trustedServerNames' in change
        ? { recoveryBoundaryAcknowledged: false }
        : {}),
    }))

  const submit = async () => {
    setError('')
    setSaved('')
    if (acknowledgementRequired(draft) && !draft.recoveryBoundaryAcknowledged) {
      setError('Acknowledge the recovery boundary before saving.')
      return
    }
    if (publish && !directory) {
      setError('Load the device groups before publishing.')
      return
    }
    setBusy(true)
    try {
      const summary = await saveServiceCertificate(draft.slug, {
        ...inputFrom(draft),
        ...(publish ? { groupIds } : {}),
      })
      // The entered challenge is dropped once stored; it is never kept or shown.
      setDraft(emptyDraft())
      setGroupIds([])
      setPublish(false)
      setEditing(false)
      setStep(0)
      setDialogOpen(false)
      setSaved(`Saved ${summary.slug} as revision ${summary.revision}.`)
      setRefreshing(true)
      try {
        await load()
      } finally {
        setRefreshing(false)
      }
    } catch (caught) {
      // The shared prompt already returned the refusal. Keep the form open so
      // the Owner can retry in this session.
      setError(errorMessage(caught, 'The configuration could not be saved.'))
    } finally {
      setBusy(false)
    }
  }

  const summaries = list.kind === 'loading' ? undefined : list.items
  const canChange = list.kind === 'ready' && !refreshing
  return (
    <ListPage
      eyebrow="Settings"
      title="Service certificates"
      description="Deliver Wi-Fi, VPN and other service identities with a built-in or external SCEP or ACME issuer."
      about={
        <p>
          Each configuration is delivered as one profile: any trusted root
          certificates first, then the certificate request, then the networks
          that use them. These identities are separate from the MDM enrolment
          identity.{' '}
          <DocumentationLink href={connectorGuideHrefs.serviceCertificates}>
            Service certificate setup and recovery
          </DocumentationLink>
        </p>
      }
      filters={
        <FilterBar label="Service certificate filters">
          <Field id="service-certificate-search" label="Search configurations">
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.currentTarget.value)}
            />
          </Field>
          <Field id="service-certificate-filter" label="Challenge status">
            <NativeSelect
              value={challengeStatus}
              onChange={(event) =>
                setChallengeStatus(event.currentTarget.value)
              }
            >
              <option value="all">All</option>
              <option value="set">Set</option>
              <option value="not-set">Not set</option>
            </NativeSelect>
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          <Button variant="outline" href={`#${builtInCAAnchor}`}>
            Built-in CA
          </Button>
          <Button variant="outline" onClick={() => void load()}>
            Refresh status
          </Button>
          <Button
            icon="plus"
            disabled={!canChange}
            onClick={() => {
              setOpeningDraft(JSON.stringify(emptyDraft()))
              setDialogOpen(true)
            }}
          >
            Configure certificate
          </Button>
        </>
      }
    >
      {saved ? <p role="status">{saved}</p> : null}
      {!dialogOpen && error ? <p role="alert">{error}</p> : null}
      {list.kind === 'loading' ? <Skeleton /> : null}
      {list.kind === 'failed' ? (
        <ErrorState
          message={
            summaries?.length
              ? `${list.message} Showing the last recorded configurations.`
              : list.message
          }
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : null}
      {summaries !== undefined ? (
        <ConfigurationTable
          items={summaries}
          query={query}
          challengeStatus={challengeStatus}
          editDisabled={!canChange}
          onEdit={(summary) => {
            if (!canChange) return
            const nextDraft = draftFrom(summary)
            setOpeningDraft(JSON.stringify(nextDraft))
            setDraft(nextDraft)
            setGroupIds(summary.groupAssignment?.groupIds ?? [])
            setPublish(false)
            setEditing(true)
            setSaved('')
            setDialogOpen(true)
          }}
        />
      ) : null}
      <BuiltInCAPanel />
      {/* Keep every table anchor available while the summaries are readable. */}
      {summaries?.map((summary) => (
        <ConfigurationPanel
          key={summary.id}
          summary={summary}
          directory={directory}
          canChange={canChange}
          onQueued={load}
        />
      ))}
      <CreateDialog
        open={dialogOpen}
        title={editing ? `Edit ${draft.slug}` : 'Configure certificate'}
        submitLabel={reviewing ? 'Save configuration' : 'Continue'}
        dirty={
          dialogOpen && (JSON.stringify(draft) !== openingDraft || publish)
        }
        busy={busy}
        error={error === '' ? undefined : error}
        onSubmit={() => {
          if (reviewing) void submit()
          else goToStep(step + 1)
        }}
        onClose={() => {
          setDialogOpen(false)
          setStep(0)
          setDraft(emptyDraft())
          setGroupIds([])
          setPublish(false)
          setEditing(false)
          setError('')
        }}
      >
        <nav aria-label="Certificate setup steps">
          <ol className="flex flex-wrap gap-2">
            {certificateSteps.map((label, index) => (
              <li
                key={label}
                aria-current={step === index ? 'step' : undefined}
              >
                <Button
                  type="button"
                  size="sm"
                  variant={step === index ? 'secondary' : 'ghost'}
                  disabled={busy}
                  onClick={() => goToStep(index)}
                >
                  {label}
                </Button>
              </li>
            ))}
          </ol>
        </nav>
        <h3 ref={stepHeading} tabIndex={-1} className="ui-panel__title">
          {certificateSteps[step]}
        </h3>
        {step === 0 ? (
          <>
            <p>
              Choose the certificate authority and where this identity is
              delivered.
            </p>
            <fieldset>
              <legend>Certificate authority</legend>
              {editing ? null : (
                <TextField
                  id="service-certificate-slug"
                  label="Name"
                  name="slug"
                  hint="Lowercase letters, digits and hyphens"
                  draft={draft}
                  onChange={update}
                />
              )}
              <TextField
                id="service-certificate-display-name"
                label="Display name"
                name="displayName"
                draft={draft}
                onChange={update}
              />
              <Field
                id="service-certificate-issuer"
                label="Issuer"
                hint={issuerChoiceHints[issuerChoice]}
              >
                <NativeSelect
                  name="issuer"
                  value={issuerChoice}
                  onChange={(event) =>
                    update(
                      changeIssuer(
                        draft,
                        event.currentTarget.value as IssuerChoice,
                      ),
                    )
                  }
                >
                  {Object.entries(issuerChoiceLabels).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
              {draft.builtIn ? (
                <p>{channelText}</p>
              ) : (
                <>
                  <TextField
                    id="service-certificate-issuer-owner"
                    label="Issuer owner"
                    name="issuerOwner"
                    hint="Who operates this CA, for example your PKI team or a hosted CA service"
                    draft={draft}
                    onChange={update}
                  />
                  <Field
                    id="service-certificate-channel"
                    label="Deliver to"
                    hint={channelTextFor(draft.channel)}
                  >
                    <NativeSelect
                      name="channel"
                      value={draft.channel}
                      onChange={(event) =>
                        update({
                          channel: event.currentTarget.value as DeliveryChannel,
                          recoveryBoundaryAcknowledged: false,
                        })
                      }
                    >
                      <option value="device">Device channel</option>
                      <option value="user">
                        Mac user channel (user keychain)
                      </option>
                    </NativeSelect>
                  </Field>
                  <TextField
                    id="service-certificate-ca-url"
                    label={
                      draft.issuer === 'acme' ? 'ACME directory URL' : 'CA URL'
                    }
                    name="caUrl"
                    draft={draft}
                    onChange={update}
                  />
                  <TextField
                    id="service-certificate-challenge"
                    label={
                      draft.issuer === 'acme'
                        ? 'Client identifier'
                        : 'Challenge'
                    }
                    name="challenge"
                    hint={
                      draft.stored &&
                      !draft.stored.builtIn &&
                      (draft.stored.issuer ?? 'scep') === draft.issuer
                        ? 'Leave blank to keep the saved value'
                        : undefined
                    }
                    draft={draft}
                    onChange={update}
                  />
                </>
              )}
            </fieldset>

            {draft.builtIn ? null : (
              <p>
                The external issuer’s challenge or client identifier is sealed
                when saved and sent to devices when their profiles are
                delivered.
              </p>
            )}
          </>
        ) : null}
        {step === 1 ? (
          <>
            <p>
              Use <code>{'{{serial_number}}'}</code>,{' '}
              <code>{'{{hardware_udid}}'}</code> or{' '}
              <code>{'{{enrolment_id}}'}</code> to identify each device in the
              certificate subject.
            </p>
            <fieldset>
              <legend>Subject and alternative names</legend>
              <TextField
                id="service-certificate-cn"
                label="Common name (CN)"
                name="commonName"
                draft={draft}
                onChange={update}
              />
              <TextField
                id="service-certificate-o"
                label="Organisation (O)"
                name="organisation"
                draft={draft}
                onChange={update}
              />
              <TextField
                id="service-certificate-ou"
                label="Organisational unit (OU)"
                name="organisationalUnit"
                draft={draft}
                onChange={update}
              />
              <TextField
                id="service-certificate-dns"
                label="DNS name"
                name="dnsName"
                draft={draft}
                onChange={update}
              />
              <TextField
                id="service-certificate-rfc822"
                label="Email (RFC 822) name"
                name="rfc822Name"
                draft={draft}
                onChange={update}
              />
              <TextField
                id="service-certificate-uri"
                label="URI"
                name="uniformResourceIdentifier"
                draft={draft}
                onChange={update}
              />
              <TextField
                id="service-certificate-upn"
                label="NT principal name"
                name="ntPrincipalName"
                draft={draft}
                onChange={update}
              />
            </fieldset>
            <fieldset>
              <legend>Group assignment</legend>
              {directory ? (
                <>
                  <Checkbox
                    label="Publish this revision to groups"
                    checked={publish}
                    onChange={setPublish}
                  />
                  {publish ? (
                    <>
                      <p>
                        Devices receive this revision when they join a selected
                        group. Clear all selections to withdraw the group
                        assignment.
                      </p>
                      {!directory.complete ? (
                        <p>
                          Only part of the group directory could be loaded.
                          Existing selections are kept.
                        </p>
                      ) : null}
                      {directory.groups.length === 0 &&
                      groupIds.length === 0 ? (
                        <p>No device groups found.</p>
                      ) : null}
                      {checklistOptions(directory, groupIds).map(
                        ({ id, name }) => (
                          <Checkbox
                            key={id}
                            label={
                              directory.groups.some((group) => group.id === id)
                                ? name
                                : `${name} (${id})`
                            }
                            checked={groupIds.includes(id)}
                            onChange={(checked) =>
                              setGroupIds((current) =>
                                checked
                                  ? [...current, id]
                                  : current.filter((value) => value !== id),
                              )
                            }
                          />
                        ),
                      )}
                    </>
                  ) : null}
                </>
              ) : directoryFailed ? (
                <p role="alert">
                  Device groups could not be loaded.{' '}
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => void loadGroups()}
                  >
                    Try again
                  </Button>
                </p>
              ) : (
                <p>Loading device groups…</p>
              )}
            </fieldset>
          </>
        ) : null}
        {step === 2 ? (
          <>
            <fieldset>
              <legend>Key and renewal</legend>
              {builtInACME ? (
                <p>
                  The device uses a hardware-bound elliptic curve key and
                  attests it with Apple Managed Device Attestation.
                </p>
              ) : draft.issuer === 'acme' ? (
                <>
                  <Field
                    id="service-certificate-acme-key-type"
                    label="Key type"
                  >
                    <NativeSelect
                      value={draft.acmeKeyType}
                      onChange={(event) => {
                        const acmeKeyType = event.currentTarget
                          .value as ACMEKeyType
                        update({
                          acmeKeyType,
                          keySize: acmeKeyType === 'RSA' ? '2048' : '256',
                          ...(acmeKeyType === 'RSA'
                            ? { hardwareBound: false, attest: false }
                            : {}),
                        })
                      }}
                    >
                      <option value="ECSECPrimeRandom">Elliptic curve</option>
                      <option value="RSA">RSA</option>
                    </NativeSelect>
                  </Field>
                  {draft.acmeKeyType === 'ECSECPrimeRandom' ? (
                    <>
                      <Checkbox
                        label="Hardware-bound key (Secure Enclave; macOS 14 or later on a Mac)"
                        checked={draft.hardwareBound}
                        onChange={(checked) =>
                          update({
                            hardwareBound: checked,
                            ...(checked
                              ? draft.keySize === '521'
                                ? { keySize: '256' }
                                : {}
                              : { attest: false }),
                          })
                        }
                      />
                      {draft.hardwareBound ? (
                        <Checkbox
                          label="Attest the device and key (Managed Device Attestation)"
                          checked={draft.attest}
                          onChange={(checked) => update({ attest: checked })}
                        />
                      ) : null}
                    </>
                  ) : null}
                  <TextField
                    id="service-certificate-acme-eku"
                    label="Extended key usage OIDs"
                    name="extendedKeyUsage"
                    hint="Comma-separated, for example 1.3.6.1.5.5.7.3.2 for client authentication"
                    draft={draft}
                    onChange={update}
                  />
                </>
              ) : null}
              <Field id="service-certificate-key-size" label="Key size">
                <NativeSelect
                  value={draft.keySize}
                  onChange={(event) =>
                    update({ keySize: event.currentTarget.value })
                  }
                >
                  {keySizeOptions(draft).map((size) => (
                    <option key={size} value={size}>
                      {draft.issuer === 'acme' && draft.acmeKeyType !== 'RSA'
                        ? `P-${size}`
                        : `${size}-bit RSA`}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
              {builtInACME ? (
                <p>Key usage is signing for TLS client authentication.</p>
              ) : (
                <Field id="service-certificate-key-usage" label="Key usage">
                  <NativeSelect
                    value={draft.keyUsage}
                    onChange={(event) =>
                      update({ keyUsage: event.currentTarget.value })
                    }
                  >
                    <option value="5">Signing and encryption</option>
                    <option value="1">Signing</option>
                    <option value="4">Encryption (no Wi-Fi or VPN)</option>
                  </NativeSelect>
                </Field>
              )}
              <TextField
                id="service-certificate-validity"
                label="Certificate validity (days)"
                name="validityDays"
                hint={
                  draft.builtIn
                    ? 'Requested validity'
                    : 'The validity your CA issues'
                }
                draft={draft}
                onChange={update}
              />
              <TextField
                id="service-certificate-window"
                label="Renewal window (days)"
                name="renewalWindowDays"
                hint="Renew in place this many days before expiry"
                draft={draft}
                onChange={update}
              />
            </fieldset>
            <fieldset>
              <legend>Trust</legend>
              <Field
                id="service-certificate-trust-anchors"
                label="Trusted root certificates (PEM)"
                hint="Self-signed CA certificates with basic constraints. A root installed by MDM is trusted for all TLS on the device, not only for this CA and Wi-Fi. To replace one, add the new root first, deliver, then remove the old one."
              >
                <textarea
                  name="trustAnchorsPem"
                  rows={6}
                  spellCheck={false}
                  value={draft.trustAnchorsPem}
                  onChange={(event) =>
                    update({ trustAnchorsPem: event.currentTarget.value })
                  }
                />
              </Field>
            </fieldset>
            <fieldset>
              <legend>Networks that use the identity</legend>
              <Checkbox
                label="Wi-Fi (EAP-TLS)"
                checked={draft.wifiEnabled}
                onChange={(checked) => update({ wifiEnabled: checked })}
              />
              {draft.wifiEnabled ? (
                <>
                  <TextField
                    id="service-certificate-ssid"
                    label="SSID"
                    name="ssid"
                    draft={draft}
                    onChange={update}
                  />
                  <Checkbox
                    label="Hidden network"
                    checked={draft.hidden}
                    onChange={(checked) => update({ hidden: checked })}
                  />
                  <Checkbox
                    label="Join automatically"
                    checked={draft.autoJoin}
                    onChange={(checked) => update({ autoJoin: checked })}
                  />
                  <TextField
                    id="service-certificate-trusted-server-names"
                    label="Trusted server names"
                    name="trustedServerNames"
                    hint="Comma-separated; * is a wildcard"
                    draft={draft}
                    onChange={update}
                  />
                  {draft.channel === 'device' ? (
                    <Checkbox
                      label="This Wi-Fi is the device’s only management route"
                      checked={draft.soleManagementRoute}
                      onChange={(checked) =>
                        update({
                          soleManagementRoute: checked,
                          recoveryBoundaryAcknowledged: false,
                        })
                      }
                    />
                  ) : null}
                </>
              ) : null}
              <Checkbox
                label="VPN (IKEv2, certificate)"
                checked={draft.vpnEnabled}
                onChange={(checked) => update({ vpnEnabled: checked })}
              />
              {draft.vpnEnabled ? (
                <>
                  <TextField
                    id="service-certificate-vpn-name"
                    label="VPN name"
                    name="vpnName"
                    draft={draft}
                    onChange={update}
                  />
                  <TextField
                    id="service-certificate-vpn-remote"
                    label="Server address"
                    name="remoteAddress"
                    draft={draft}
                    onChange={update}
                  />
                  <TextField
                    id="service-certificate-vpn-remote-id"
                    label="Remote identifier"
                    name="remoteIdentifier"
                    draft={draft}
                    onChange={update}
                  />
                  <TextField
                    id="service-certificate-vpn-local-id"
                    label="Local identifier"
                    name="localIdentifier"
                    draft={draft}
                    onChange={update}
                  />
                </>
              ) : null}
            </fieldset>
          </>
        ) : null}
        {reviewing ? (
          <>
            <FactList
              label="Configuration review"
              items={[
                {
                  label: 'Name',
                  value: draft.displayName || draft.slug || null,
                },
                { label: 'Issuer', value: issuerChoiceLabels[issuerChoice] },
                { label: 'Delivery', value: channelTextFor(draft.channel) },
                {
                  label: 'Group assignment',
                  value: publish
                    ? groupIds.length === 0
                      ? 'Withdraw group assignment'
                      : groupIds
                          .map(
                            (id) =>
                              directory?.groups.find((group) => group.id === id)
                                ?.name ?? id,
                          )
                          .join(', ')
                    : 'Keep current group assignment',
                },
                {
                  label: 'Subject common name',
                  value: draft.commonName || null,
                },
                {
                  label: 'Renewal window',
                  value: draft.renewalWindowDays
                    ? `${draft.renewalWindowDays} days before expiry`
                    : null,
                },
                {
                  label: 'Networks',
                  value:
                    [
                      draft.wifiEnabled ? 'Wi-Fi' : '',
                      draft.vpnEnabled ? 'VPN' : '',
                    ]
                      .filter(Boolean)
                      .join(' and ') || 'None selected',
                },
              ]}
            />
            {acknowledgementRequired(draft) ? (
              <div
                role="note"
                data-testid="service-certificate-recovery-boundary-form"
              >
                <Badge tone="warn" dot>
                  {recoveryBoundaryName}
                </Badge>
                <p>
                  {leavesRecoveryBoundary(draft)
                    ? leavingBoundaryText
                    : recoveryBoundaryText}
                </p>
                <Checkbox
                  label="I understand the recovery boundary"
                  checked={draft.recoveryBoundaryAcknowledged}
                  onChange={(checked) =>
                    update({ recoveryBoundaryAcknowledged: checked })
                  }
                />
              </div>
            ) : null}
          </>
        ) : null}
      </CreateDialog>
    </ListPage>
  )
}
