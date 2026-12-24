-- brewmdm-migration: 287
-- from-digest: cd20283446e2ef5a1abf80ecea681d11cbb2462c81838760febdb224b8d28eff
-- to-digest: 45efc176a60a429a765333fbcc2dcb2f4eb9f1c816c2726031d992415f5a23f4
-- Grouped storage for three features. Each feature lands separately and binds to
-- the names below.

-- #2938: a script that runs as the service account may take parameters, as a
-- signed-in-user script already may. Only the rule on the execution context is
-- widened; the server keeps refusing such a script until the feature lands.
ALTER TABLE public.managed_script_revisions
    DROP CONSTRAINT managed_script_revisions_execution_context_check,
    ADD CONSTRAINT managed_script_revisions_execution_context_check
    CHECK (execution_context IN ('coordinator-root','signed-in-user','daemon-non-root'));

-- #2938: only an assignment repeats, so a Run now or a retry has no interval. The
-- old rule was false, not unknown, for those two and refused every such permit.
-- PostgreSQL named it; the migration test proves that the name is this rule's.
ALTER TABLE public.managed_script_permits
    DROP CONSTRAINT managed_script_permits_check,
    ADD CONSTRAINT managed_script_permits_interval_check
    CHECK (interval_seconds IS NULL OR (interval_seconds>0 AND trigger_kind='assignment'));

-- #4359: one row for each run of failures that made the operator's CA unavailable.
-- The open row stops a second notice; the next certificate the CA issues clears it.
CREATE TABLE mdm_enrolment_issuer_outages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    issuer_id uuid NOT NULL REFERENCES mdm_enrolment_issuers(id),
    raised_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    cause text NOT NULL CHECK (cause IN ('dns','connect','tls','timeout','http-status',
        'not-scep','capabilities','ca-untrusted','rejected','pending','bad-reply',
        'leaf-key','leaf-chain','leaf-validity','leaf-shape')),
    failures integer NOT NULL CHECK (failures > 0),
    cleared_at timestamptz
);
CREATE UNIQUE INDEX mdm_enrolment_issuer_outages_one_open ON mdm_enrolment_issuer_outages (issuer_id) WHERE cleared_at IS NULL;
REVOKE ALL ON mdm_enrolment_issuer_outages FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_enrolment_issuer_outages TO brewmdm_app;
GRANT UPDATE (cleared_at) ON mdm_enrolment_issuer_outages TO brewmdm_app;

-- #4359: a notification names its record by uuid. The primary key stays the
-- certificate digest.
ALTER TABLE mdm_enrolment_issuer_unrecorded_leaves
    ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD CONSTRAINT mdm_enrolment_issuer_unrecorded_leaves_id_key UNIQUE (id);

-- #4359: the list of certificates to revoke reads only identities an operator's CA issued.
CREATE INDEX mdm_scep_identities_external_idx ON mdm_scep_identities (expires_at) WHERE issuer_id IS NOT NULL;

INSERT INTO notification_event_catalogue(event_type, display_name) VALUES
    ('mdm.enrolment-issuer.unavailable', 'Enrolment CA not issuing'),
    ('mdm.enrolment-issuer.revocation-due', 'Enrolment certificate to revoke at your CA');

-- #4416: one alert for each certificate in an enrolment CA chain, as fragment 1617
-- does for device certificates.
CREATE TABLE mdm_enrolment_chain_expiry_alarms (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    certificate_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(certificate_sha256) = 32),
    authority text NOT NULL CHECK (authority IN ('built-in', 'external')),
    subject text NOT NULL,
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    transition text NOT NULL CHECK (transition IN ('expiring', 'expired')),
    recorded_at timestamptz NOT NULL CHECK (isfinite(recorded_at))
);
REVOKE ALL ON mdm_enrolment_chain_expiry_alarms FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_enrolment_chain_expiry_alarms TO brewmdm_app;
