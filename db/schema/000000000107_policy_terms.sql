-- Candidate evidence is retained exactly as authenticated agent bytes. The
-- structured child rows support bounded reporting without replacing the raw
-- audit fact or normalising its licence expression.
CREATE TABLE install_candidate_licence_evidence (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    observation_id uuid NOT NULL,
    collected_at timestamptz NOT NULL,
    candidate_kind text NOT NULL CHECK (candidate_kind IN ('formula', 'cask')),
    candidate_identity text NOT NULL CHECK (candidate_identity <> ''),
    closure_complete boolean NOT NULL,
    raw_evidence bytea NOT NULL CHECK (octet_length(raw_evidence) > 0),
    received_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, observation_id)
);

CREATE TABLE install_candidate_licence_evidence_packages (
    device_id uuid NOT NULL,
    observation_id uuid NOT NULL,
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    direct boolean NOT NULL,
    closure_depth bigint NOT NULL CHECK (closure_depth >= 0),
    licence_expression text,
    PRIMARY KEY (device_id, observation_id, package_kind, package_identity),
    FOREIGN KEY (device_id, observation_id)
        REFERENCES install_candidate_licence_evidence (device_id, observation_id)
        ON DELETE CASCADE,
    CHECK ((direct AND closure_depth = 0) OR (NOT direct AND closure_depth > 0))
);

CREATE INDEX install_candidate_licence_evidence_recent_idx
    ON install_candidate_licence_evidence (collected_at DESC, device_id, observation_id);

REVOKE ALL ON install_candidate_licence_evidence,
    install_candidate_licence_evidence_packages FROM PUBLIC;
GRANT SELECT, INSERT ON install_candidate_licence_evidence,
    install_candidate_licence_evidence_packages TO brewmdm_app;
