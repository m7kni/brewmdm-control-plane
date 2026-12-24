import type {
  MDMCertificateExpiry,
  MDMDeviceCertificate,
  MDMDeviceCertificates,
} from '../../admin-api'
import { Badge, Panel, Table, Timestamp } from '../../components'

const expiryLabels: Record<MDMCertificateExpiry, string> = {
  expired: 'Expired',
  expiring: 'Expiring soon',
  valid: 'Valid',
  unknown: 'Unreadable',
}
const expiryTones: Record<
  MDMCertificateExpiry,
  'danger' | 'warn' | 'success' | 'neutral'
> = {
  expired: 'danger',
  expiring: 'warn',
  valid: 'success',
  unknown: 'neutral',
}

const sourceLabels: Record<MDMDeviceCertificate['source'], string> = {
  'certificate-list': 'CertificateList',
  declarative: 'Declarative status',
}

export const truncatedCertificatesText =
  'The device reported more certificates than BrewMDM keeps for one device, so this list may be incomplete.'

/** The certificate inventory counts the summary line states. */
export function certificateExpiryCounts(
  certificates: MDMDeviceCertificates,
): Readonly<Record<MDMCertificateExpiry, number>> {
  const counts: Record<MDMCertificateExpiry, number> = {
    expired: 0,
    expiring: 0,
    valid: 0,
    unknown: 0,
  }
  for (const item of certificates.items) counts[item.expiry] += 1
  return counts
}

/** Whole days in the expiry warning window, as the console states it. */
export function expiryWindowDays(certificates: MDMDeviceCertificates): number {
  return Math.round(certificates.expiryWarningSeconds / 86400)
}

export function DeviceCertificates({
  certificates,
}: {
  readonly certificates: MDMDeviceCertificates
}) {
  const counts = certificateExpiryCounts(certificates)
  return (
    <section aria-label="Certificates">
      <Panel>
        <h2>Certificates</h2>
        <p>
          Certificates and identities the device reported, from its last
          CertificateList reply and its declarative certificate status. Expiring
          soon means within {expiryWindowDays(certificates)} days.
        </p>
        {certificates.status === 'unavailable' ? (
          <p>No certificate report is available yet.</p>
        ) : (
          <>
            <p>
              {certificates.items.length}{' '}
              {certificates.items.length === 1 ? 'certificate' : 'certificates'}
              : {counts.expired} expired, {counts.expiring} expiring soon,{' '}
              {counts.valid} valid, {counts.unknown} unreadable.
            </p>
            {certificates.truncated ? (
              <p role="note">{truncatedCertificatesText}</p>
            ) : null}
            <Table
              caption="Device certificates"
              rows={certificates.items}
              rowKey={(row) => `${row.source}/${row.identifier}`}
              empty="The device reported no certificates."
              columns={[
                {
                  key: 'commonName',
                  header: 'Name',
                  render: (row) => row.commonName ?? 'Not reported',
                },
                {
                  key: 'expiry',
                  header: 'State',
                  render: (row) => (
                    <Badge tone={expiryTones[row.expiry]} dot>
                      {expiryLabels[row.expiry]}
                    </Badge>
                  ),
                },
                {
                  key: 'notAfter',
                  header: 'Expires',
                  render: (row) =>
                    row.notAfter === null ? (
                      'Unknown'
                    ) : (
                      <Timestamp
                        value={{ kind: 'rfc3339', value: row.notAfter }}
                      />
                    ),
                },
                {
                  key: 'issuer',
                  header: 'Issuer',
                  render: (row) => row.issuer ?? 'Unknown',
                },
                {
                  key: 'isIdentity',
                  header: 'Identity',
                  render: (row) =>
                    row.isIdentity === null
                      ? 'Not reported'
                      : row.isIdentity
                        ? 'Yes'
                        : 'No',
                },
                {
                  key: 'source',
                  header: 'Source',
                  render: (row) =>
                    row.declarationIdentifier === null
                      ? sourceLabels[row.source]
                      : `${sourceLabels[row.source]} (${row.declarationIdentifier})`,
                },
                {
                  key: 'serialNumber',
                  header: 'Serial and fingerprint',
                  render: (row) => (
                    <dl>
                      <div>
                        <dt>Serial</dt>
                        <dd className="ui-machine-value">
                          {row.serialNumber ?? 'Unknown'}
                        </dd>
                      </div>
                      <div>
                        <dt>SHA-256</dt>
                        <dd className="ui-machine-value">
                          {row.sha256 ?? 'Not reported'}
                        </dd>
                      </div>
                    </dl>
                  ),
                },
              ]}
            />
          </>
        )}
      </Panel>
    </section>
  )
}
