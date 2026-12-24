-- brewmdm-migration: 020
-- from-digest: badf7dfcbd1e89101d895109ce04d88cefe0135bf83fed7d9da0d267e5b5b0f2
-- to-digest: cdd069c9e7502dad3c6ec96d4d15868b10eb77d79e7e02dd9f7abb459919c116
-- Customer-operated mirror coordination stores metadata only. Only credential and offer
-- digests use byte columns; no bottle, manifest or payload content is stored.
CREATE TABLE mirror_materialiser_credentials (
    credential_id uuid PRIMARY KEY,
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity (instance_id),
    audience text NOT NULL CHECK (audience = 'brewmdm.homebrew-mirror-materialiser/v1'),
    token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
    created_by_owner_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (expires_at > created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at),
    UNIQUE (instance_id, audience, token_digest)
);

CREATE TABLE mirror_materialisation_jobs (
    materialisation_job_id uuid PRIMARY KEY,
    materialisation_job_digest text NOT NULL UNIQUE CHECK (materialisation_job_digest ~ '^[A-Za-z0-9_-]{43}$'),
    assignment_id uuid NOT NULL,
    assignment_revision bigint NOT NULL CHECK (assignment_revision > 0),
    assignment_digest text NOT NULL CHECK (assignment_digest ~ '^[A-Za-z0-9_-]{43}$'),
    materialisation_plan_id uuid NOT NULL,
    materialisation_plan_digest text NOT NULL CHECK (materialisation_plan_digest ~ '^[A-Za-z0-9_-]{43}$'),
    formula_name text NOT NULL CHECK (formula_name <> '' AND octet_length(formula_name) <= 255),
    bottle_tag text NOT NULL CHECK (bottle_tag <> '' AND octet_length(bottle_tag) <= 255),
    upstream_url text NOT NULL CHECK (upstream_url ~ '^https://[^/?#]+/[^?#]+$' AND octet_length(upstream_url) <= 2048),
    artefact_sha256 text NOT NULL CHECK (artefact_sha256 ~ '^[0-9a-f]{64}$'),
    mirror_url text NOT NULL CHECK (mirror_url ~ '^https://[^/?#]+/[^?#]+$' AND octet_length(mirror_url) <= 2048),
    created_by_owner_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    CHECK (upstream_url <> mirror_url),
    CHECK (valid_until > created_at),
    UNIQUE (materialisation_job_id, materialisation_job_digest),
    FOREIGN KEY (assignment_id, assignment_revision, assignment_digest)
        REFERENCES mirror_assignments (assignment_id, assignment_revision, assignment_digest)
);

CREATE INDEX mirror_materialisation_jobs_claimable
    ON mirror_materialisation_jobs (created_at, materialisation_job_id);

CREATE TABLE mirror_materialisation_job_claims (
    materialisation_job_id uuid PRIMARY KEY REFERENCES mirror_materialisation_jobs (materialisation_job_id),
    lease_id uuid NOT NULL UNIQUE,
    lease_generation bigint NOT NULL CHECK (lease_generation > 0),
    materialiser_credential_id uuid NOT NULL REFERENCES mirror_materialiser_credentials (credential_id),
    state text NOT NULL CHECK (state IN ('active', 'completed')),
    claimed_at timestamptz NOT NULL,
    lease_expires_at timestamptz NOT NULL,
    completed_at timestamptz,
    CHECK (lease_expires_at > claimed_at),
    CHECK ((state = 'completed') = (completed_at IS NOT NULL)),
    CHECK (completed_at IS NULL OR completed_at >= claimed_at),
    UNIQUE (materialisation_job_id, lease_id, lease_generation)
);

CREATE TABLE mirror_materialisation_records (
    materialisation_record_id uuid PRIMARY KEY,
    receipt_id uuid NOT NULL UNIQUE,
    materialisation_job_id uuid NOT NULL,
    materialisation_job_digest text NOT NULL CHECK (materialisation_job_digest ~ '^[A-Za-z0-9_-]{43}$'),
    claim_lease_id uuid NOT NULL,
    claim_lease_generation bigint NOT NULL CHECK (claim_lease_generation > 0),
    materialisation_plan_id uuid NOT NULL,
    materialisation_plan_digest text NOT NULL CHECK (materialisation_plan_digest ~ '^[A-Za-z0-9_-]{43}$'),
    formula_name text NOT NULL CHECK (formula_name <> '' AND octet_length(formula_name) <= 255),
    bottle_tag text NOT NULL CHECK (bottle_tag <> '' AND octet_length(bottle_tag) <= 255),
    artefact_sha256 text NOT NULL CHECK (artefact_sha256 ~ '^[0-9a-f]{64}$'),
    mirror_url text NOT NULL CHECK (mirror_url ~ '^https://[^/?#]+/[^?#]+$' AND octet_length(mirror_url) <= 2048),
    upstream_url text NOT NULL CHECK (upstream_url ~ '^https://[^/?#]+/[^?#]+$' AND octet_length(upstream_url) <= 2048),
    upstream_artefact_sha256 text NOT NULL CHECK (upstream_artefact_sha256 ~ '^[0-9a-f]{64}$'),
    served_url text NOT NULL CHECK (served_url ~ '^https://[^/?#]+/[^?#]+$' AND octet_length(served_url) <= 2048),
    served_artefact_sha256 text NOT NULL CHECK (served_artefact_sha256 ~ '^[0-9a-f]{64}$'),
    verification_state text NOT NULL CHECK (verification_state = 'verified'),
    materialiser_credential_id uuid NOT NULL REFERENCES mirror_materialiser_credentials (credential_id),
    recorded_at timestamptz NOT NULL,
    verified_at timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    CHECK (upstream_artefact_sha256 = artefact_sha256),
    CHECK (served_artefact_sha256 = artefact_sha256),
    CHECK (served_url = mirror_url),
    CHECK (upstream_url <> served_url),
    CHECK (verified_at = recorded_at),
    CHECK (valid_until > recorded_at),
    FOREIGN KEY (materialisation_job_id, materialisation_job_digest)
        REFERENCES mirror_materialisation_jobs (materialisation_job_id, materialisation_job_digest),
    FOREIGN KEY (materialisation_job_id, claim_lease_id, claim_lease_generation)
        REFERENCES mirror_materialisation_job_claims (materialisation_job_id, lease_id, lease_generation)
);

CREATE INDEX mirror_materialisation_records_lookup
    ON mirror_materialisation_records (
        materialisation_plan_id,
        materialisation_plan_digest,
        formula_name,
        bottle_tag,
        recorded_at DESC
    );

-- Every authenticated evaluation is retained, including repeated requests after authority changes.
CREATE TABLE mirror_artefact_admission_decisions (
    admission_decision_id uuid PRIMARY KEY,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    operation_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL,
    offer_digest bytea NOT NULL CHECK (octet_length(offer_digest) = 32),
    assignment_id uuid NOT NULL,
    assignment_revision bigint NOT NULL CHECK (assignment_revision > 0),
    assignment_digest text NOT NULL CHECK (assignment_digest ~ '^[A-Za-z0-9_-]{43}$'),
    authority_version bigint NOT NULL CHECK (authority_version > 0),
    active_key_id uuid NOT NULL,
    materialisation_job_id uuid NOT NULL,
    materialisation_job_digest text NOT NULL CHECK (materialisation_job_digest ~ '^[A-Za-z0-9_-]{43}$'),
    materialisation_plan_id uuid NOT NULL,
    materialisation_plan_digest text NOT NULL CHECK (materialisation_plan_digest ~ '^[A-Za-z0-9_-]{43}$'),
    formula_name text NOT NULL CHECK (formula_name <> '' AND octet_length(formula_name) <= 255),
    bottle_tag text NOT NULL CHECK (bottle_tag <> '' AND octet_length(bottle_tag) <= 255),
    artefact_sha256 text NOT NULL CHECK (artefact_sha256 ~ '^[0-9a-f]{64}$'),
    mirror_url text NOT NULL CHECK (mirror_url ~ '^https://[^/?#]+/[^?#]+$' AND octet_length(mirror_url) <= 2048),
    decision text NOT NULL CHECK (decision IN ('admitted', 'refused')),
    reason text NOT NULL CHECK (reason IN (
        'verified',
        'operation-not-admissible',
        'queued',
        'not-eligible',
        'authority-key-mismatch',
        'authority-version-mismatch',
        'delivery-attempt-mismatch',
        'delivery-attempt-not-active',
        'offer-mismatch',
        'lease-expired',
        'no-current-assignment',
        'assignment-not-selected',
        'assignment-mismatch',
        'materialisation-plan-mismatch',
        'no-materialisation-record',
        'artefact-mismatch',
        'unverified',
        'stale'
    )),
    decided_at timestamptz NOT NULL,
    CHECK ((decision = 'admitted') = (reason = 'verified'))
);

CREATE INDEX mirror_artefact_admission_decisions_request_history
    ON mirror_artefact_admission_decisions (endpoint_id, operation_id, delivery_attempt_id, offer_digest, decided_at);

REVOKE ALL ON mirror_materialiser_credentials,
    mirror_materialisation_jobs,
    mirror_materialisation_job_claims,
    mirror_materialisation_records,
    mirror_artefact_admission_decisions FROM PUBLIC;
GRANT SELECT, INSERT ON mirror_materialiser_credentials,
    mirror_materialisation_jobs,
    mirror_materialisation_job_claims,
    mirror_materialisation_records,
    mirror_artefact_admission_decisions TO brewmdm_app;
GRANT UPDATE (revoked_at) ON mirror_materialiser_credentials TO brewmdm_app;
GRANT UPDATE (lease_id, lease_generation, materialiser_credential_id, state, claimed_at, lease_expires_at, completed_at)
    ON mirror_materialisation_job_claims TO brewmdm_app;
