-- SBOM signing authority is deliberately separate from policy authority.
-- Epoch material is an AES-GCM wrapped 32-byte P-256 scalar; no wrapping
-- material is stored here.
CREATE TABLE sbom_attestation_authorities (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    authority_id uuid NOT NULL UNIQUE,
    source_id text NOT NULL UNIQUE CHECK (
        source_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
    ),
    created_at timestamptz NOT NULL
);

CREATE TABLE sbom_attestation_epochs (
    authority_id uuid NOT NULL REFERENCES sbom_attestation_authorities (authority_id),
    epoch bigint NOT NULL CHECK (epoch > 0),
    state text NOT NULL CHECK (state IN ('active', 'retired')),
    activated_at timestamptz NOT NULL,
    retired_at timestamptz,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 65 AND get_byte(public_key, 0) = 4),
    key_fingerprint bytea NOT NULL CHECK (octet_length(key_fingerprint) = 32),
    wrapping_key_reference text NOT NULL CHECK (
        octet_length(wrapping_key_reference) BETWEEN 1 AND 255
        AND wrapping_key_reference = convert_from(convert_to(wrapping_key_reference, 'UTF8'), 'UTF8')
        AND wrapping_key_reference LIKE 'brewmdm.sbom-attestation/1/%'
    ),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) = 32),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    PRIMARY KEY (authority_id, epoch),
    UNIQUE (authority_id, key_fingerprint),
    CHECK (
        (state = 'active' AND retired_at IS NULL)
        OR (state = 'retired' AND retired_at IS NOT NULL AND retired_at > activated_at)
    )
);

CREATE UNIQUE INDEX sbom_attestation_epochs_one_active
    ON sbom_attestation_epochs (authority_id)
    WHERE state = 'active';

-- A retained ZIP is the complete export artifact. The immutable projections
-- selected from the repeatable-read snapshot are retained separately from its
-- package payload, and are mirrored in the payload-free bulk-read receipt.
CREATE TABLE sbom_attestation_artifacts (
    id uuid PRIMARY KEY,
    requested_by_user_id uuid NOT NULL REFERENCES users (id),
    format text NOT NULL CHECK (format IN ('cyclonedx-1.7-json', 'spdx-3.0.1-jsonld')),
    scope_type text NOT NULL CHECK (scope_type IN ('device', 'fleet')),
    scope_device_id uuid REFERENCES managed_endpoints (id),
    source_at timestamptz NOT NULL,
    generated_at timestamptz NOT NULL,
    authority_id uuid NOT NULL,
    signing_epoch bigint NOT NULL CHECK (signing_epoch > 0),
    key_fingerprint bytea NOT NULL CHECK (octet_length(key_fingerprint) = 32),
    maximum_components bigint NOT NULL CHECK (maximum_components > 0),
    component_count bigint NOT NULL CHECK (component_count >= 0 AND component_count <= maximum_components),
    truncated boolean NOT NULL,
    document_length bigint NOT NULL CHECK (document_length > 0),
    document_sha256 bytea NOT NULL CHECK (octet_length(document_sha256) = 32),
    verifier_metadata_sha256 bytea NOT NULL CHECK (octet_length(verifier_metadata_sha256) = 32),
    bundle_sha256 bytea NOT NULL CHECK (octet_length(bundle_sha256) = 32),
    bundle bytea NOT NULL CHECK (octet_length(bundle) > 0),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    CHECK ((scope_type = 'device') = (scope_device_id IS NOT NULL)),
    CHECK (generated_at >= source_at),
    CHECK (NOT truncated OR component_count = maximum_components),
    FOREIGN KEY (authority_id, signing_epoch)
        REFERENCES sbom_attestation_epochs (authority_id, epoch),
    UNIQUE (id, requested_by_user_id)
);

CREATE TABLE sbom_attestation_artifact_inventory_selections (
    artifact_id uuid NOT NULL REFERENCES sbom_attestation_artifacts (id) ON DELETE CASCADE,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    inventory_head_observation_id uuid NOT NULL,
    inventory_content_observation_id uuid NOT NULL,
    source_collection_time timestamptz NOT NULL,
    content_collection_time timestamptz NOT NULL,
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    evidence_content_hash text NOT NULL CHECK (evidence_content_hash <> ''),
    evidence_content_hash_algorithm text,
    PRIMARY KEY (artifact_id, device_id),
    FOREIGN KEY (device_id, inventory_head_observation_id)
        REFERENCES homebrew_inventory_observations (device_id, observation_id),
    FOREIGN KEY (device_id, inventory_content_observation_id)
        REFERENCES homebrew_inventory_observations (device_id, observation_id),
    CHECK (evidence_content_hash_algorithm IS NULL OR evidence_content_hash_algorithm <> '')
);

CREATE TABLE sbom_attestation_export_bulk_reads (
    id uuid PRIMARY KEY,
    -- Deliberately not a foreign key: the payload-bearing artifact expires,
    -- while this payload-free security receipt is durable evidence of the
    -- bulk read that created it.
    artifact_id uuid NOT NULL UNIQUE,
    actor_user_id uuid NOT NULL REFERENCES users (id),
    capability text NOT NULL CHECK (capability = 'sbom.export'),
    format text NOT NULL CHECK (format IN ('cyclonedx-1.7-json', 'spdx-3.0.1-jsonld')),
    applied_scope jsonb NOT NULL CHECK (jsonb_typeof(applied_scope) = 'object'),
    signing_epoch bigint NOT NULL CHECK (signing_epoch > 0),
    key_fingerprint bytea NOT NULL CHECK (octet_length(key_fingerprint) = 32),
    maximum_components bigint NOT NULL CHECK (maximum_components > 0),
    component_count bigint NOT NULL CHECK (component_count >= 0 AND component_count <= maximum_components),
    truncated boolean NOT NULL,
    document_sha256 bytea NOT NULL CHECK (octet_length(document_sha256) = 32),
    verifier_metadata_sha256 bytea NOT NULL CHECK (octet_length(verifier_metadata_sha256) = 32),
    bundle_sha256 bytea NOT NULL CHECK (octet_length(bundle_sha256) = 32),
    inventory_selections jsonb NOT NULL CHECK (jsonb_typeof(inventory_selections) = 'array'),
    occurred_at timestamptz NOT NULL,
    CHECK (NOT truncated OR component_count = maximum_components)
);

-- Downloads and standalone verifier-metadata exports are independent bulk
-- reads. Their payload-free receipts outlive any expired artifact payload.
CREATE TABLE sbom_attestation_access_bulk_reads (
    id uuid PRIMARY KEY,
    operation text NOT NULL CHECK (operation IN ('artifact.download', 'verifier-metadata.export')),
    actor_user_id uuid NOT NULL REFERENCES users (id),
    capability text NOT NULL CHECK (capability IN ('sbom.export', 'sbom.verifier-metadata.export')),
    artifact_id uuid,
    applied_scope jsonb NOT NULL CHECK (jsonb_typeof(applied_scope) = 'object'),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    occurred_at timestamptz NOT NULL,
    CHECK (
        (operation = 'artifact.download' AND capability = 'sbom.export' AND artifact_id IS NOT NULL)
        OR
        (operation = 'verifier-metadata.export' AND capability = 'sbom.verifier-metadata.export' AND artifact_id IS NULL)
    )
);

-- This intentionally contains no package or inventory evidence. It is written
-- only after a failed export transaction cannot produce a conformant SBOM.
CREATE TABLE sbom_unsupported_evidence_audits (
    id uuid PRIMARY KEY,
    event_type text NOT NULL CHECK (event_type = 'sbom.export.unsupported_evidence'),
    requester_user_id uuid NOT NULL REFERENCES users (id),
    format text NOT NULL CHECK (format IN ('cyclonedx-1.7-json', 'spdx-3.0.1-jsonld')),
    applied_scope jsonb NOT NULL CHECK (jsonb_typeof(applied_scope) = 'object'),
    reason_code text NOT NULL CHECK (reason_code = 'required-evidence-unavailable'),
    affected_component_count bigint NOT NULL CHECK (affected_component_count >= 0),
    occurred_at timestamptz NOT NULL
);

CREATE INDEX sbom_attestation_artifacts_expiry_idx
    ON sbom_attestation_artifacts (expires_at, id);
CREATE INDEX sbom_attestation_artifacts_requester_idx
    ON sbom_attestation_artifacts (requested_by_user_id, created_at DESC, id);
CREATE INDEX sbom_attestation_export_bulk_reads_occurred_idx
    ON sbom_attestation_export_bulk_reads (occurred_at, id);
CREATE INDEX sbom_attestation_access_bulk_reads_occurred_idx
    ON sbom_attestation_access_bulk_reads (occurred_at, id);
CREATE INDEX sbom_unsupported_evidence_audits_occurred_idx
    ON sbom_unsupported_evidence_audits (occurred_at, id);

REVOKE ALL ON sbom_attestation_authorities, sbom_attestation_epochs,
    sbom_attestation_artifacts, sbom_attestation_artifact_inventory_selections,
    sbom_attestation_export_bulk_reads, sbom_attestation_access_bulk_reads,
    sbom_unsupported_evidence_audits FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON sbom_attestation_authorities, sbom_attestation_epochs TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON sbom_attestation_artifacts,
    sbom_attestation_artifact_inventory_selections TO brewmdm_app;
GRANT SELECT, INSERT ON sbom_attestation_export_bulk_reads TO brewmdm_app;
GRANT SELECT, INSERT ON sbom_attestation_access_bulk_reads TO brewmdm_app;
GRANT SELECT, INSERT ON sbom_unsupported_evidence_audits TO brewmdm_app;
