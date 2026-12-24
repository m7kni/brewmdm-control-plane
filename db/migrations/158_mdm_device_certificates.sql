-- brewmdm-migration: 158
-- from-digest: 7a4be63e1e4410d3fbc555f9911631e190f8f5f58fd661bd333c32ad68fbc29a
-- to-digest: 9a6f001b619c9755f45fc521162e537abd80ccddaf211bd26656939de471eeed

-- Certificates installed on managed devices (#1597): every certificate a
-- CertificateList reply or the declarative security.certificate.list status
-- item reports, parsed from the DER data Apple sends. Apple sends only the
-- common name, is-identity and the certificate bytes; subject, issuer,
-- serial, validity and the SHA-256 fingerprint come from parsing them. A
-- certificate that cannot be parsed is kept as unreadable, never dropped.
--
-- Each source replaces its own rows: a CertificateList reply replaces the
-- enrolment's certificate-list rows; a full status report replaces its
-- declarative rows and an incremental one updates the identifiers it names.
CREATE TABLE mdm_device_certificates (
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    source text NOT NULL CHECK (source IN ('certificate-list', 'declarative')),
    item_key text NOT NULL CHECK (item_key <> '' AND octet_length(item_key) <= 1024),
    state text NOT NULL CHECK (state IN ('parsed', 'unreadable')),
    common_name text CHECK (octet_length(common_name) <= 4096),
    subject text CHECK (octet_length(subject) <= 4096),
    issuer text CHECK (octet_length(issuer) <= 4096),
    serial_number text CHECK (serial_number ~ '^-?[0-9A-F]{1,128}$'),
    not_before timestamptz,
    not_after timestamptz,
    is_identity boolean,
    sha256_fingerprint text CHECK (sha256_fingerprint ~ '^[0-9a-f]{64}$'),
    declaration_identifier text CHECK (octet_length(declaration_identifier) <= 4096),
    command_id uuid REFERENCES mdm_commands(id) ON DELETE RESTRICT,
    report_id uuid,
    observed_at timestamptz NOT NULL CHECK (isfinite(observed_at)),
    PRIMARY KEY (enrolment_id, source, item_key),
    CONSTRAINT mdm_device_certificates_parsed_check CHECK (state <> 'parsed'
        OR (serial_number IS NOT NULL AND not_before IS NOT NULL AND not_after IS NOT NULL AND sha256_fingerprint IS NOT NULL)),
    CONSTRAINT mdm_device_certificates_provenance_check CHECK (
        (source = 'certificate-list' AND command_id IS NOT NULL AND report_id IS NULL)
        OR (source = 'declarative' AND report_id IS NOT NULL AND command_id IS NULL))
);
CREATE INDEX mdm_device_certificates_not_after_idx ON mdm_device_certificates(not_after, enrolment_id) WHERE not_after IS NOT NULL;
CREATE INDEX mdm_device_certificates_command_idx ON mdm_device_certificates(command_id) WHERE command_id IS NOT NULL;

-- A device acknowledged a profile carrying a certificate after this time, so
-- the next sweep asks for its CertificateList whatever the cadence.
CREATE TABLE mdm_certificate_inventory_requests (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    requested_at timestamptz NOT NULL CHECK (isfinite(requested_at))
);

REVOKE ALL ON mdm_device_certificates, mdm_certificate_inventory_requests FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_device_certificates TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (requested_at) ON mdm_certificate_inventory_requests TO brewmdm_app;
