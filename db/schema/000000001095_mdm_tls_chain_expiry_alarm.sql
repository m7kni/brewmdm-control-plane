-- TLS chain expiry alarm (BMC-0180). The control plane terminates no TLS
-- itself: the chain devices and browsers see is presented by whatever fronts
-- the public origins. The maintenance runner observes it by handshake and
-- records only the earliest expiry instant across the presented chains, so a
-- renewed chain replaces the observation and earlier claims stop showing.
-- No certificate bytes, subject, issuer or host is stored.
ALTER TABLE mdm_credential_expiry_alarms DROP CONSTRAINT mdm_credential_expiry_alarms_credential_kind_check;
ALTER TABLE mdm_credential_expiry_alarms ADD CONSTRAINT mdm_credential_expiry_alarms_credential_kind_check
    CHECK (credential_kind IN ('push-certificate', 'ade-token', 'tls-chain'));

CREATE TABLE mdm_tls_chain_observations (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    observed_at timestamptz NOT NULL CHECK (isfinite(observed_at))
);
REVOKE ALL ON mdm_tls_chain_observations FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_tls_chain_observations TO brewmdm_app;
GRANT UPDATE (expires_at, observed_at) ON mdm_tls_chain_observations TO brewmdm_app;
