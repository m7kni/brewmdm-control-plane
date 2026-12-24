ALTER TABLE managed_endpoints
    ADD COLUMN update_ring text NOT NULL DEFAULT 'broad'
        CHECK (update_ring IN ('canary', 'early', 'broad'));

CREATE TABLE endpoint_update_releases (
    id uuid PRIMARY KEY,
    release_version text NOT NULL CHECK (release_version <> ''),
    endpoint_update_variant text NOT NULL CHECK (endpoint_update_variant IN ('test', 'production')),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    halted_at timestamptz,
    UNIQUE (id, endpoint_update_variant),
    UNIQUE (release_version, endpoint_update_variant)
);

CREATE TABLE endpoint_update_release_manifests (
    release_id uuid NOT NULL REFERENCES endpoint_update_releases (id) ON DELETE CASCADE,
    ring text NOT NULL CHECK (ring IN ('canary', 'early', 'broad')),
    endpoint_update_variant text NOT NULL CHECK (endpoint_update_variant IN ('test', 'production')),
    manifest_id uuid NOT NULL UNIQUE,
    manifest_digest bytea NOT NULL,
    signed_manifest bytea NOT NULL CHECK (octet_length(signed_manifest) > 0),
    verified_at timestamptz NOT NULL,
    PRIMARY KEY (release_id, ring),
    UNIQUE (release_id, ring, manifest_id, endpoint_update_variant),
    UNIQUE (release_id, manifest_id, endpoint_update_variant),
    UNIQUE (manifest_digest),
    UNIQUE (manifest_digest, endpoint_update_variant),
    FOREIGN KEY (release_id, endpoint_update_variant)
        REFERENCES endpoint_update_releases (id, endpoint_update_variant)
);

CREATE TABLE endpoint_update_rollback_directives (
    directive_id uuid PRIMARY KEY,
    from_manifest_digest bytea NOT NULL UNIQUE,
    to_manifest_digest bytea NOT NULL,
    endpoint_update_variant text NOT NULL CHECK (endpoint_update_variant IN ('test', 'production')),
    signed_directive bytea NOT NULL CHECK (octet_length(signed_directive) > 0),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    verified_at timestamptz NOT NULL,
    CHECK (expires_at > issued_at),
    CHECK (from_manifest_digest <> to_manifest_digest),
    FOREIGN KEY (from_manifest_digest, endpoint_update_variant)
        REFERENCES endpoint_update_release_manifests (manifest_digest, endpoint_update_variant),
    FOREIGN KEY (to_manifest_digest, endpoint_update_variant)
        REFERENCES endpoint_update_release_manifests (manifest_digest, endpoint_update_variant)
);

CREATE TABLE endpoint_update_rollout_rings (
    release_id uuid NOT NULL REFERENCES endpoint_update_releases (id) ON DELETE CASCADE,
    ring text NOT NULL CHECK (ring IN ('canary', 'early', 'broad')),
    state text NOT NULL CHECK (state IN ('pending', 'active', 'halted', 'complete')),
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (release_id, ring)
);

CREATE TABLE endpoint_update_promotion_history (
    id uuid PRIMARY KEY,
    release_id uuid NOT NULL REFERENCES endpoint_update_releases (id) ON DELETE CASCADE,
    ring text NOT NULL CHECK (ring IN ('canary', 'early', 'broad')),
    from_state text NOT NULL CHECK (from_state IN ('pending', 'active', 'halted', 'complete')),
    to_state text NOT NULL CHECK (to_state IN ('pending', 'active', 'halted', 'complete')),
    reason text NOT NULL CHECK (reason IN ('manual-promotion', 'manual-halt', 'automatic-failure-threshold')),
    actor_user_id uuid REFERENCES users (id),
    occurred_at timestamptz NOT NULL,
    CHECK (
        (reason IN ('manual-promotion', 'manual-halt') AND actor_user_id IS NOT NULL)
        OR (reason = 'automatic-failure-threshold' AND actor_user_id IS NULL)
    )
);

CREATE INDEX endpoint_update_promotion_history_release_idx
    ON endpoint_update_promotion_history (release_id, occurred_at, id);

CREATE TABLE endpoint_update_assignments (
    release_id uuid NOT NULL REFERENCES endpoint_update_releases (id) ON DELETE CASCADE,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    ring text NOT NULL CHECK (ring IN ('canary', 'early', 'broad')),
    manifest_id uuid NOT NULL,
    endpoint_update_variant text NOT NULL CHECK (endpoint_update_variant IN ('test', 'production')),
    state text NOT NULL CHECK (state IN ('assigned', 'staged', 'applied', 'failed')),
    last_refusal_stage text CHECK (last_refusal_stage IN ('receipt-drain', 'terminal-reconcile', 'staging', 'staged-read', 'receipt-read', 'admission', 'download', 'assessment', 'stage-write', 'acknowledgement', 'rollback-authorization', 'apply')),
    last_refusal_cause text CHECK (last_refusal_cause IN ('manifest-undecodable', 'trust-root-unknown', 'signature-mismatch', 'package-identifier-mismatch', 'developer-team-mismatch', 'agent-version-out-of-range', 'macos-version-out-of-range', 'manifest-expired', 'rollback-directive-mismatch', 'manifest-rejected', 'rollback-floor', 'rollback-source-absent', 'package-rejected', 'assessment-rejected', 'staged-package-conflict', 'receipt-conflict', 'invalid-manifest-identifier', 'persistence', 'transport-failure', 'invalid-response', 'invalid-request', 'apply-attempts-exhausted', 'installer-failed', 'unclassified')),
    refusal_count bigint NOT NULL DEFAULT 0 CHECK (refusal_count >= 0),
    first_refused_at timestamptz,
    last_refused_at timestamptz,
    failure_stage text CHECK (failure_stage IN ('receipt-drain', 'terminal-reconcile', 'staging', 'staged-read', 'receipt-read', 'admission', 'download', 'assessment', 'stage-write', 'acknowledgement', 'rollback-authorization', 'apply')),
    failure_cause text CHECK (failure_cause IN ('manifest-undecodable', 'trust-root-unknown', 'signature-mismatch', 'package-identifier-mismatch', 'developer-team-mismatch', 'agent-version-out-of-range', 'macos-version-out-of-range', 'manifest-expired', 'rollback-directive-mismatch', 'manifest-rejected', 'rollback-floor', 'rollback-source-absent', 'package-rejected', 'assessment-rejected', 'staged-package-conflict', 'receipt-conflict', 'invalid-manifest-identifier', 'persistence', 'transport-failure', 'invalid-response', 'invalid-request', 'apply-attempts-exhausted', 'installer-failed', 'unclassified')),
    assigned_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK ((last_refusal_stage IS NULL) = (last_refusal_cause IS NULL)),
    CHECK ((failure_stage IS NULL) = (failure_cause IS NULL)),
    CHECK ((state = 'failed') = (failure_stage IS NOT NULL AND failure_cause IS NOT NULL)),
    PRIMARY KEY (release_id, device_id),
    FOREIGN KEY (release_id, ring, manifest_id, endpoint_update_variant)
        REFERENCES endpoint_update_release_manifests (release_id, ring, manifest_id, endpoint_update_variant),
    FOREIGN KEY (release_id, endpoint_update_variant)
        REFERENCES endpoint_update_releases (id, endpoint_update_variant),
    FOREIGN KEY (device_id, endpoint_update_variant)
        REFERENCES managed_endpoints (id, endpoint_update_variant)
);

CREATE INDEX endpoint_update_assignments_rollout_idx
    ON endpoint_update_assignments (release_id, ring, state, assigned_at, device_id);

CREATE TABLE endpoint_update_packages (
    release_id uuid NOT NULL,
    manifest_id uuid PRIMARY KEY,
    endpoint_update_variant text NOT NULL CHECK (endpoint_update_variant IN ('test', 'production')),
    package_sha256 bytea NOT NULL,
    signed_size bigint NOT NULL,
    UNIQUE (release_id, manifest_id, endpoint_update_variant),
    FOREIGN KEY (release_id, manifest_id, endpoint_update_variant)
        REFERENCES endpoint_update_release_manifests (release_id, manifest_id, endpoint_update_variant)
);

REVOKE ALL ON endpoint_update_releases, endpoint_update_release_manifests,
    endpoint_update_rollout_rings, endpoint_update_promotion_history,
    endpoint_update_assignments, endpoint_update_rollback_directives,
    endpoint_update_packages FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON endpoint_update_releases,
    endpoint_update_release_manifests, endpoint_update_rollout_rings,
    endpoint_update_promotion_history, endpoint_update_assignments TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON endpoint_update_rollback_directives TO brewmdm_app;
GRANT SELECT, INSERT ON endpoint_update_packages TO brewmdm_app;
GRANT UPDATE (update_ring) ON managed_endpoints TO brewmdm_app;
