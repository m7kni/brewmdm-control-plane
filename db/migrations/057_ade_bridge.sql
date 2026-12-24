-- brewmdm-migration: 057
-- from-digest: fb8adc3e65b8842d487a43a024af81f436096516f6e4642e3a0b9a4f7c1d8d7f
-- to-digest: 5a8bf832cc88501ecd0709878b82caa9089a9123dc7ab8c2ba65581935376e81
-- ADE observation receipts and signed-claim lifecycle persistence.
-- No legacy observation, identity or authority is backfilled.
-- Local observation evidence only: this does not grant hardware identity or
-- enrolment authority. Legacy observations are deliberately not backfilled.
-- The attempt is committed before the page transaction. Rollback, cancellation
-- or process loss therefore cannot leave an earlier success looking current.
CREATE TABLE mdm_ade_sync_attempts (
    attempt_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    server_id varchar(255) NOT NULL CHECK (length(server_id) > 0),
    credential_version varchar(255) NOT NULL CHECK (length(credential_version) > 0)
);
CREATE INDEX mdm_ade_sync_attempts_scope ON mdm_ade_sync_attempts(server_id, credential_version, attempt_id);

CREATE TABLE mdm_ade_sync_receipts (
    receipt_id uuid PRIMARY KEY,
    attempt_id bigint NOT NULL UNIQUE REFERENCES mdm_ade_sync_attempts(attempt_id),
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    credential_version varchar(255) NOT NULL CHECK (length(credential_version) > 0),
    baseline_receipt_id uuid NOT NULL REFERENCES mdm_ade_sync_receipts(receipt_id),
    predecessor_receipt_id uuid REFERENCES mdm_ade_sync_receipts(receipt_id),
    full_fetch boolean NOT NULL,
    sync_started_at timestamptz NOT NULL,
    sync_completed_at timestamptz NOT NULL,
    CHECK (sync_started_at <= sync_completed_at),
    CHECK ((full_fetch AND baseline_receipt_id = receipt_id AND predecessor_receipt_id IS NULL)
        OR (NOT full_fetch AND baseline_receipt_id <> receipt_id AND predecessor_receipt_id IS NOT NULL))
);

ALTER TABLE mdm_ade_sync_state ADD COLUMN bridge_receipt_id uuid REFERENCES mdm_ade_sync_receipts(receipt_id);
-- Fresh observation metadata is separate from effective provider facts: an
-- idempotent replay may refresh readback custody without changing those facts.
CREATE TABLE mdm_ade_bridge_readbacks (
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    serial_number varchar(127) NOT NULL CHECK (length(serial_number) > 0),
    receipt_id uuid NOT NULL REFERENCES mdm_ade_sync_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    PRIMARY KEY (server_id, serial_number)
);
ALTER TABLE mdm_ade_profiles ADD COLUMN defined_credential_version varchar(255);
ALTER TABLE mdm_ade_profile_assignments ADD COLUMN credential_version varchar(255);

-- A command's exact intent is committed under the server-state fence BEFORE
-- provider work. Absence of its atomic completion remains uncertain indefinitely,
-- across credential versions. There is deliberately no expiry/recovery writer.
CREATE TABLE mdm_ade_assignment_intents (
    intent_id uuid PRIMARY KEY,
    command_order bigint GENERATED ALWAYS AS IDENTITY UNIQUE NOT NULL,
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    credential_version varchar(255) NOT NULL CHECK (length(credential_version) > 0),
    profile_uuid varchar(255) NOT NULL CHECK (length(profile_uuid) > 0),
    serials text[] NOT NULL CHECK (cardinality(serials) BETWEEN 1 AND 1000),
    attempt integer NOT NULL CHECK (attempt BETWEEN 1 AND 3),
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX mdm_ade_assignment_intents_scope ON mdm_ade_assignment_intents(server_id, command_order);
CREATE TABLE mdm_ade_assignment_completions (
    intent_id uuid PRIMARY KEY REFERENCES mdm_ade_assignment_intents(intent_id),
    completed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE mdm_ade_profile_assignments ADD COLUMN intent_id uuid REFERENCES mdm_ade_assignment_intents(intent_id);

CREATE TABLE mdm_ade_bridge_assignment_receipts (
    assignment_receipt_id bigint GENERATED ALWAYS AS IDENTITY (SEQUENCE NAME mdm_ade_bridge_assignment_receipt_seq) PRIMARY KEY,
    intent_id uuid REFERENCES mdm_ade_assignment_completions(intent_id),
    UNIQUE (intent_id, serial_number),
    server_id varchar(255) NOT NULL REFERENCES mdm_ade_sync_state(server_id),
    credential_version varchar(255) NOT NULL CHECK (length(credential_version) > 0),
    profile_uuid varchar(255) NOT NULL CHECK (length(profile_uuid) > 0),
    serial_number varchar(127) NOT NULL CHECK (length(serial_number) > 0),
    state text NOT NULL CHECK (state IN ('SUCCESS','THROTTLED','NOT_ACCESSIBLE','FAILED','upstream-rejected')),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX mdm_ade_bridge_assignment_receipts_scope ON mdm_ade_bridge_assignment_receipts(server_id, credential_version, serial_number, observed_at);

-- Retain each page's relevant claims, not only its deduped current projection.
-- A later matching row must not erase an observed deletion or contradiction.
CREATE TABLE mdm_ade_bridge_observations (
    observation_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    receipt_id uuid NOT NULL REFERENCES mdm_ade_sync_receipts(receipt_id) DEFERRABLE INITIALLY DEFERRED,
    serial_number varchar(127) NOT NULL CHECK (length(serial_number) > 0),
    deleted boolean NOT NULL,
    profile_uuid varchar(255),
    profile_status text
);
CREATE INDEX mdm_ade_bridge_observations_serial ON mdm_ade_bridge_observations(serial_number, receipt_id);
CREATE INDEX mdm_ade_sync_receipts_scope ON mdm_ade_sync_receipts(server_id, credential_version, sync_completed_at);

REVOKE ALL ON mdm_ade_sync_attempts, mdm_ade_sync_receipts, mdm_ade_bridge_observations, mdm_ade_bridge_readbacks, mdm_ade_bridge_assignment_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_sync_attempts, mdm_ade_sync_receipts, mdm_ade_bridge_observations, mdm_ade_bridge_assignment_receipts TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON mdm_ade_bridge_readbacks TO brewmdm_app;
GRANT USAGE ON SEQUENCE mdm_ade_sync_attempts_attempt_id_seq, mdm_ade_bridge_observations_observation_id_seq, mdm_ade_bridge_assignment_receipt_seq TO brewmdm_app;
REVOKE ALL ON mdm_ade_assignment_intents, mdm_ade_assignment_completions FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_assignment_intents, mdm_ade_assignment_completions TO brewmdm_app;
GRANT USAGE ON SEQUENCE mdm_ade_assignment_intents_command_order_seq TO brewmdm_app;

CREATE TABLE mdm_ade_profile_provenance (
    challenge_sha256 bytea PRIMARY KEY
        REFERENCES mdm_issued_profile_rights(challenge_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT,
    server_id varchar(255) COLLATE "C" NOT NULL CHECK (octet_length(server_id) BETWEEN 1 AND 255),
    credential_reference text NOT NULL CHECK (credential_reference = 'postgres:mdm-ade-token'),
    credential_version uuid NOT NULL
        REFERENCES mdm_ade_token_custody(custody_id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    intended_profile_uuid varchar(255) COLLATE "C" NOT NULL CHECK (octet_length(intended_profile_uuid) BETWEEN 1 AND 255),
    serial_number varchar(127) COLLATE "C" NOT NULL CHECK (serial_number ~ '^[!-~]+$'),
    claimed_udid varchar(255) COLLATE "C" NOT NULL CHECK (claimed_udid ~ '^[!-~]+$'),
    signer_policy_id text NOT NULL CHECK (signer_policy_id = 'brewmdm.ade.machineinfo.signed-claim-lineage.v1'),
    machineinfo_sha256 bytea NOT NULL CHECK (octet_length(machineinfo_sha256)=32),
    machineinfo_signer_sha256 bytea NOT NULL CHECK (octet_length(machineinfo_signer_sha256)=32),
    machineinfo_anchor_sha256 bytea NOT NULL CHECK (octet_length(machineinfo_anchor_sha256)=32),
    machineinfo_metadata jsonb NOT NULL CHECK (jsonb_typeof(machineinfo_metadata)='object'),
    rights_mask bigint NOT NULL CHECK (rights_mask BETWEEN 1 AND 8191),
    reserved_at timestamptz NOT NULL,
    pending_deadline timestamptz NOT NULL CHECK (pending_deadline=reserved_at+interval '15 minutes'),
    UNIQUE (challenge_sha256,server_id,serial_number,claimed_udid)
);
CREATE INDEX mdm_ade_provenance_serial ON mdm_ade_profile_provenance(server_id,serial_number,challenge_sha256);
CREATE INDEX mdm_ade_provenance_udid ON mdm_ade_profile_provenance(claimed_udid,challenge_sha256);
CREATE INDEX mdm_ade_provenance_credential ON mdm_ade_profile_provenance(credential_version);

-- First accepted Authenticate ONLY. Its generation is the real RETURNING value
-- from this same owned transaction's RotateMDMAuthenticationGeneration query.
-- No FK to mutable mdm_devices.authentication_generation: historical evidence
-- must survive genuine replacement. No current-generation backfill permitted.
CREATE TABLE mdm_ade_bridge_authentications (
    challenge_sha256 bytea PRIMARY KEY REFERENCES mdm_ade_profile_provenance(challenge_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT,
    certificate_sha256 bytea NOT NULL REFERENCES mdm_issued_profile_identities(certificate_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    authentication_generation uuid NOT NULL CHECK (authentication_generation<>'00000000-0000-0000-0000-000000000000'),
    authenticated_at timestamptz NOT NULL,
    UNIQUE(challenge_sha256,device_channel_id,authentication_generation)
);
CREATE INDEX mdm_ade_authentication_channel ON mdm_ade_bridge_authentications(device_channel_id,challenge_sha256);
CREATE INDEX mdm_ade_authentication_certificate ON mdm_ade_bridge_authentications(certificate_sha256);

CREATE TABLE mdm_ade_bridge_renewals (
    successor_certificate_sha256 bytea PRIMARY KEY REFERENCES mdm_issued_profile_identities(certificate_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    predecessor_certificate_sha256 bytea NOT NULL REFERENCES mdm_issued_profile_identities(certificate_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT,
    challenge_sha256 bytea NOT NULL REFERENCES mdm_ade_profile_provenance(challenge_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT,
    device_channel_id varchar(255) NOT NULL,
    authentication_generation uuid NOT NULL,
    actual_enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    accepted_at timestamptz NOT NULL,
    CHECK (successor_certificate_sha256<>predecessor_certificate_sha256),
    UNIQUE (successor_certificate_sha256,challenge_sha256),
    FOREIGN KEY(challenge_sha256,device_channel_id,authentication_generation)
        REFERENCES mdm_ade_bridge_authentications(challenge_sha256,device_channel_id,authentication_generation) ON UPDATE NO ACTION ON DELETE RESTRICT
);
CREATE INDEX mdm_ade_renewal_challenge ON mdm_ade_bridge_renewals(challenge_sha256,accepted_at,successor_certificate_sha256);
CREATE INDEX mdm_ade_renewal_predecessor ON mdm_ade_bridge_renewals(predecessor_certificate_sha256);
CREATE INDEX mdm_ade_renewal_enrolment ON mdm_ade_bridge_renewals(actual_enrolment_id);

-- Append-only lifecycle ledger. issued is an event, not an extra live state:
-- the bridge stays reserved until Authenticate. A retained UUID is a historical
-- snapshot once activation occurred; NULL is mandatory before TokenUpdate.
CREATE TABLE mdm_ade_bridge_events (
    challenge_sha256 bytea NOT NULL REFERENCES mdm_ade_profile_provenance(challenge_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT,
    revision bigint NOT NULL CHECK (revision>0),
    previous_revision bigint,
    kind text NOT NULL CHECK(kind IN ('reserved','issued','authenticated','activated','renewed','renewal-attached','expired','superseded','checked-out','retired')),
    state text NOT NULL CHECK(state IN ('reserved','authenticated','active','expired','superseded','checked-out','retired')),
    initial_certificate_sha256 bytea REFERENCES mdm_issued_profile_identities(certificate_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    current_certificate_sha256 bytea REFERENCES mdm_issued_profile_identities(certificate_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    device_channel_id varchar(255) REFERENCES mdm_devices(device_channel_id) ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    actual_enrolment_id uuid REFERENCES mdm_enrolments(id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    renewal_certificate_sha256 bytea REFERENCES mdm_ade_bridge_renewals(successor_certificate_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    successor_challenge_sha256 bytea REFERENCES mdm_ade_profile_provenance(challenge_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT,
    retirement_id uuid REFERENCES mdm_enrolment_retirement_receipts(id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    reason text CHECK(reason IN ('deadline','credential-version','eligibility-lost','replacement','signed-checkout','owner-retirement')),
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY(challenge_sha256,revision),
    FOREIGN KEY(challenge_sha256,previous_revision) REFERENCES mdm_ade_bridge_events(challenge_sha256,revision) ON UPDATE NO ACTION ON DELETE RESTRICT,
    CONSTRAINT mdm_ade_event_renewal_challenge_fk FOREIGN KEY(renewal_certificate_sha256,challenge_sha256)
        REFERENCES mdm_ade_bridge_renewals(successor_certificate_sha256,challenge_sha256)
        ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    CHECK ((revision=1 AND previous_revision IS NULL AND kind='reserved') OR (revision>1 AND previous_revision IS NOT NULL AND previous_revision=revision-1 AND kind<>'reserved')),
    CHECK ((initial_certificate_sha256 IS NULL)=(current_certificate_sha256 IS NULL)),
    CHECK (device_channel_id IS NULL OR initial_certificate_sha256 IS NOT NULL),
    CHECK (actual_enrolment_id IS NULL OR device_channel_id IS NOT NULL),
    CHECK ((state='reserved' AND device_channel_id IS NULL AND actual_enrolment_id IS NULL)
        OR (state='authenticated' AND device_channel_id IS NOT NULL AND actual_enrolment_id IS NULL)
        OR (state='active' AND device_channel_id IS NOT NULL AND actual_enrolment_id IS NOT NULL)
        OR state IN ('expired','superseded','checked-out','retired')),
    CHECK ((kind IN ('reserved','issued') AND state='reserved') OR (kind='authenticated' AND state='authenticated')
        OR (kind IN ('activated','renewed','renewal-attached') AND state='active') OR (kind IN ('expired','superseded','checked-out','retired') AND state=kind)),
    CHECK ((kind='reserved' AND initial_certificate_sha256 IS NULL) OR (kind<>'reserved')),
    CHECK (kind<>'issued' OR initial_certificate_sha256 IS NOT NULL),
    CHECK ((kind IN ('renewed','renewal-attached'))=(renewal_certificate_sha256 IS NOT NULL)),
    CHECK ((kind='superseded')=(successor_challenge_sha256 IS NOT NULL)),
    CHECK (successor_challenge_sha256 IS NULL OR successor_challenge_sha256<>challenge_sha256),
    CHECK ((kind='retired')=(retirement_id IS NOT NULL)),
    CHECK (((kind='expired' AND reason IN ('deadline','credential-version','eligibility-lost'))
        OR (kind='superseded' AND reason='replacement') OR (kind='checked-out' AND reason='signed-checkout')
        OR (kind='retired' AND reason='owner-retirement')
        OR (kind NOT IN ('expired','superseded','checked-out','retired') AND reason IS NULL)) IS TRUE)
);
CREATE INDEX mdm_ade_event_channel ON mdm_ade_bridge_events(device_channel_id,challenge_sha256,revision);
CREATE INDEX mdm_ade_event_enrolment ON mdm_ade_bridge_events(actual_enrolment_id,challenge_sha256,revision);
CREATE INDEX mdm_ade_event_retirement ON mdm_ade_bridge_events(retirement_id,challenge_sha256);
CREATE INDEX mdm_ade_event_successor ON mdm_ade_bridge_events(successor_challenge_sha256);
CREATE INDEX mdm_ade_event_initial_signer ON mdm_ade_bridge_events(initial_certificate_sha256);
CREATE INDEX mdm_ade_event_current_signer ON mdm_ade_bridge_events(current_certificate_sha256);
CREATE INDEX mdm_ade_event_renewal ON mdm_ade_bridge_events(renewal_certificate_sha256);

-- One final admission transcript for each initial-transition event. This is
-- retained local evidence, never a cached capability authorizing later steps.
CREATE TABLE mdm_ade_bridge_admissions (
    challenge_sha256 bytea NOT NULL,
    revision bigint NOT NULL,
    envelope_revision bigint NOT NULL CHECK(envelope_revision>0),
    credential_expires_at timestamptz NOT NULL,
    receipt_id uuid NOT NULL REFERENCES mdm_ade_sync_receipts(receipt_id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    baseline_receipt_id uuid NOT NULL REFERENCES mdm_ade_sync_receipts(receipt_id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    readback_receipt_id uuid NOT NULL REFERENCES mdm_ade_sync_receipts(receipt_id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    assignment_intent_id uuid NOT NULL REFERENCES mdm_ade_assignment_completions(intent_id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    assignment_receipt_id bigint NOT NULL REFERENCES mdm_ade_bridge_assignment_receipts(assignment_receipt_id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    sync_started_at timestamptz NOT NULL,
    sync_completed_at timestamptz NOT NULL,
    checked_at timestamptz NOT NULL,
    PRIMARY KEY(challenge_sha256,revision),
    FOREIGN KEY(challenge_sha256,revision) REFERENCES mdm_ade_bridge_events(challenge_sha256,revision) ON UPDATE NO ACTION ON DELETE RESTRICT,
    CHECK(sync_started_at<=sync_completed_at AND sync_completed_at<=checked_at AND checked_at<credential_expires_at)
);
CREATE INDEX mdm_ade_admission_receipt ON mdm_ade_bridge_admissions(receipt_id);
CREATE INDEX mdm_ade_admission_baseline ON mdm_ade_bridge_admissions(baseline_receipt_id);
CREATE INDEX mdm_ade_admission_readback ON mdm_ade_bridge_admissions(readback_receipt_id);
CREATE INDEX mdm_ade_admission_intent ON mdm_ade_bridge_admissions(assignment_intent_id);
CREATE INDEX mdm_ade_admission_assignment ON mdm_ade_bridge_admissions(assignment_receipt_id);

CREATE TABLE mdm_ade_enrolment_bridges (
    challenge_sha256 bytea PRIMARY KEY,
    server_id varchar(255) COLLATE "C" NOT NULL,
    serial_number varchar(127) COLLATE "C" NOT NULL,
    claimed_udid varchar(255) COLLATE "C" NOT NULL,
    revision bigint NOT NULL CHECK(revision>0),
    state text NOT NULL CHECK(state IN ('reserved','authenticated','active','expired','superseded','checked-out','retired')),
    initial_certificate_sha256 bytea REFERENCES mdm_issued_profile_identities(certificate_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    current_certificate_sha256 bytea REFERENCES mdm_issued_profile_identities(certificate_sha256) ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    device_channel_id varchar(255) REFERENCES mdm_devices(device_channel_id) ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED,
    actual_enrolment_id uuid REFERENCES mdm_enrolments(id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    updated_at timestamptz NOT NULL,
    FOREIGN KEY(challenge_sha256,server_id,serial_number,claimed_udid)
        REFERENCES mdm_ade_profile_provenance(challenge_sha256,server_id,serial_number,claimed_udid) ON UPDATE NO ACTION ON DELETE RESTRICT,
    FOREIGN KEY(challenge_sha256,revision) REFERENCES mdm_ade_bridge_events(challenge_sha256,revision) ON UPDATE NO ACTION ON DELETE RESTRICT,
    CHECK ((initial_certificate_sha256 IS NULL)=(current_certificate_sha256 IS NULL)),
    CHECK (device_channel_id IS NULL OR (initial_certificate_sha256 IS NOT NULL AND device_channel_id=claimed_udid)),
    CHECK (actual_enrolment_id IS NULL OR device_channel_id IS NOT NULL),
    CHECK ((state='reserved' AND device_channel_id IS NULL AND actual_enrolment_id IS NULL)
        OR (state='authenticated' AND device_channel_id IS NOT NULL AND actual_enrolment_id IS NULL)
        OR (state='active' AND device_channel_id IS NOT NULL AND actual_enrolment_id IS NOT NULL)
        OR state IN ('expired','superseded','checked-out','retired'))
);
-- Credential version is deliberately ABSENT from both pending unique keys;
-- server_id is deliberately ABSENT from the global claimed-UDID key.
CREATE UNIQUE INDEX mdm_ade_pending_serial ON mdm_ade_enrolment_bridges(server_id,serial_number) WHERE state IN ('reserved','authenticated');
CREATE UNIQUE INDEX mdm_ade_pending_udid ON mdm_ade_enrolment_bridges(claimed_udid) WHERE state IN ('reserved','authenticated');
CREATE UNIQUE INDEX mdm_ade_active_serial ON mdm_ade_enrolment_bridges(server_id,serial_number) WHERE state='active';
CREATE UNIQUE INDEX mdm_ade_active_udid ON mdm_ade_enrolment_bridges(claimed_udid) WHERE state='active';
CREATE UNIQUE INDEX mdm_ade_active_channel ON mdm_ade_enrolment_bridges(device_channel_id) WHERE state='active';
CREATE INDEX mdm_ade_bridge_channel_history ON mdm_ade_enrolment_bridges(device_channel_id,challenge_sha256);
CREATE INDEX mdm_ade_bridge_udid_history ON mdm_ade_enrolment_bridges(claimed_udid,challenge_sha256);
CREATE INDEX mdm_ade_bridge_serial_history ON mdm_ade_enrolment_bridges(server_id,serial_number,challenge_sha256);
CREATE INDEX mdm_ade_bridge_enrolment_history ON mdm_ade_enrolment_bridges(actual_enrolment_id,challenge_sha256);
CREATE INDEX mdm_ade_bridge_initial_signer ON mdm_ade_enrolment_bridges(initial_certificate_sha256);
CREATE INDEX mdm_ade_bridge_current_signer ON mdm_ade_enrolment_bridges(current_certificate_sha256);

CREATE FUNCTION refuse_mdm_ade_bridge_history_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'ADE bridge history is immutable'; END;
$$;
REVOKE ALL ON FUNCTION refuse_mdm_ade_bridge_history_mutation() FROM PUBLIC;
CREATE TRIGGER mdm_ade_provenance_immutable BEFORE UPDATE OR DELETE ON mdm_ade_profile_provenance FOR EACH ROW EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_authentication_immutable BEFORE UPDATE OR DELETE ON mdm_ade_bridge_authentications FOR EACH ROW EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_renewal_immutable BEFORE UPDATE OR DELETE ON mdm_ade_bridge_renewals FOR EACH ROW EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_event_immutable BEFORE UPDATE OR DELETE ON mdm_ade_bridge_events FOR EACH ROW EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_admission_immutable BEFORE UPDATE OR DELETE ON mdm_ade_bridge_admissions FOR EACH ROW EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_bridge_no_delete BEFORE DELETE ON mdm_ade_enrolment_bridges FOR EACH ROW EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_provenance_no_truncate BEFORE TRUNCATE ON mdm_ade_profile_provenance FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_authentication_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_authentications FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_renewal_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_renewals FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_event_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_events FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_admission_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_admissions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();
CREATE TRIGGER mdm_ade_bridge_no_truncate BEFORE TRUNCATE ON mdm_ade_enrolment_bridges FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_ade_bridge_history_mutation();

-- Projection writes must match one complete intended ledger postimage. This
-- checks structure/monotonicity, not the private caller's authority or crypto.
CREATE FUNCTION guard_mdm_ade_bridge_projection() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE e public.mdm_ade_bridge_events%ROWTYPE;
BEGIN
 IF TG_OP='INSERT' AND (NEW.revision<>1 OR NEW.state<>'reserved') THEN RAISE EXCEPTION 'invalid initial bridge'; END IF;
 IF TG_OP='UPDATE' THEN
  IF (NEW.challenge_sha256,NEW.server_id,NEW.serial_number,NEW.claimed_udid) IS DISTINCT FROM (OLD.challenge_sha256,OLD.server_id,OLD.serial_number,OLD.claimed_udid)
     OR NEW.revision<>OLD.revision+1 OR NEW.updated_at<OLD.updated_at
     OR OLD.state IN ('expired','superseded','checked-out','retired')
     OR (OLD.initial_certificate_sha256 IS NOT NULL AND NEW.initial_certificate_sha256 IS DISTINCT FROM OLD.initial_certificate_sha256)
     OR (OLD.device_channel_id IS NOT NULL AND NEW.device_channel_id IS DISTINCT FROM OLD.device_channel_id)
     OR (OLD.actual_enrolment_id IS NOT NULL AND NEW.actual_enrolment_id IS DISTINCT FROM OLD.actual_enrolment_id) THEN
   RAISE EXCEPTION 'bridge identity or terminal mutation refused';
  END IF;
 END IF;
 SELECT * INTO STRICT e FROM public.mdm_ade_bridge_events WHERE challenge_sha256=NEW.challenge_sha256 AND revision=NEW.revision;
 IF (NEW.state,NEW.initial_certificate_sha256,NEW.current_certificate_sha256,NEW.device_channel_id,NEW.actual_enrolment_id,NEW.updated_at)
    IS DISTINCT FROM (e.state,e.initial_certificate_sha256,e.current_certificate_sha256,e.device_channel_id,e.actual_enrolment_id,e.occurred_at) THEN
  RAISE EXCEPTION 'bridge differs from event postimage';
 END IF;
 IF TG_OP='UPDATE' AND OLD.current_certificate_sha256 IS NOT NULL AND e.kind<>'renewal-attached' AND NEW.current_certificate_sha256 IS DISTINCT FROM OLD.current_certificate_sha256 THEN RAISE EXCEPTION 'unexpected signer replacement'; END IF;
 IF e.kind='renewal-attached' AND NEW.current_certificate_sha256 IS DISTINCT FROM e.renewal_certificate_sha256 THEN RAISE EXCEPTION 'renewal attachment differs'; END IF;
 IF TG_OP='UPDATE' AND NOT (
    (OLD.state='reserved' AND e.kind='issued' AND OLD.initial_certificate_sha256 IS NULL)
 OR (OLD.state='reserved' AND e.kind='authenticated' AND OLD.initial_certificate_sha256 IS NOT NULL)
 OR (OLD.state='authenticated' AND e.kind='activated')
 OR (OLD.state='active' AND e.kind IN ('renewed','renewal-attached','superseded'))
 OR (OLD.state IN ('reserved','authenticated') AND e.kind='expired')
 OR (OLD.state IN ('authenticated','active') AND e.kind='checked-out')
 OR (e.kind='retired')) THEN RAISE EXCEPTION 'invalid bridge transition'; END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION guard_mdm_ade_bridge_projection() FROM PUBLIC;
CREATE TRIGGER mdm_ade_bridge_projection BEFORE INSERT OR UPDATE ON mdm_ade_enrolment_bridges FOR EACH ROW EXECUTE FUNCTION guard_mdm_ade_bridge_projection();

-- Closed final ledger/projection conjunction, deferred for producer-owned
-- Authenticate RETURNING and SCEP identity/link inserts in the same transaction.
CREATE FUNCTION check_mdm_ade_bridge_history() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE b public.mdm_ade_enrolment_bridges%ROWTYPE; p public.mdm_ade_profile_provenance%ROWTYPE;
BEGIN
 SELECT * INTO STRICT p FROM public.mdm_ade_profile_provenance WHERE challenge_sha256=NEW.challenge_sha256;
 SELECT * INTO STRICT b FROM public.mdm_ade_enrolment_bridges WHERE challenge_sha256=NEW.challenge_sha256;
 IF b.revision<>(SELECT max(revision) FROM public.mdm_ade_bridge_events WHERE challenge_sha256=b.challenge_sha256)
    OR NOT EXISTS(SELECT 1 FROM public.mdm_issued_profile_rights r JOIN public.mdm_scep_challenges c ON c.digest=r.challenge_sha256 WHERE r.challenge_sha256=p.challenge_sha256 AND r.rights_mask=p.rights_mask AND r.issued_at=p.reserved_at AND c.expires_at=p.pending_deadline)
    OR EXISTS(SELECT 1 FROM public.mdm_ade_bridge_events e WHERE e.challenge_sha256=b.challenge_sha256 AND e.kind IN ('reserved','issued','authenticated','activated') AND NOT EXISTS(SELECT 1 FROM public.mdm_ade_bridge_admissions a WHERE a.challenge_sha256=e.challenge_sha256 AND a.revision=e.revision))
    OR EXISTS(SELECT 1 FROM public.mdm_ade_bridge_events e WHERE e.challenge_sha256=b.challenge_sha256 AND (e.initial_certificate_sha256 IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.mdm_issued_profile_identities i WHERE i.certificate_sha256=e.initial_certificate_sha256 AND i.challenge_sha256=b.challenge_sha256) OR e.current_certificate_sha256 IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.mdm_issued_profile_identities i WHERE i.certificate_sha256=e.current_certificate_sha256 AND i.challenge_sha256=b.challenge_sha256)))
    OR (b.device_channel_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.mdm_ade_bridge_authentications a WHERE a.challenge_sha256=b.challenge_sha256 AND a.device_channel_id=b.device_channel_id AND a.certificate_sha256=b.initial_certificate_sha256))
    OR (b.state='active' AND NOT EXISTS(SELECT 1 FROM public.mdm_enrolments n WHERE n.id=b.actual_enrolment_id AND n.device_channel_id=b.device_channel_id AND n.normalised_id=b.device_channel_id AND n.user_channel_id IS NULL AND n.enrolment_type='device'))
    OR EXISTS(SELECT 1 FROM public.mdm_ade_bridge_renewals r WHERE r.challenge_sha256=b.challenge_sha256 AND (NOT EXISTS(SELECT 1 FROM public.mdm_issued_profile_identities i WHERE i.certificate_sha256=r.predecessor_certificate_sha256 AND i.challenge_sha256=b.challenge_sha256) OR NOT EXISTS(SELECT 1 FROM public.mdm_issued_profile_identities i WHERE i.certificate_sha256=r.successor_certificate_sha256 AND i.challenge_sha256=b.challenge_sha256)))
    -- E asserts a channel and actual UUID; its generation is the immutable H
    -- witness, NOT mdm_devices' later current generation. Bind the Rn actually
    -- cited by each event (not merely all Rn rows belonging to this bridge).
    OR EXISTS(SELECT 1 FROM public.mdm_ade_bridge_events e
       WHERE e.challenge_sha256=b.challenge_sha256 AND e.renewal_certificate_sha256 IS NOT NULL
         AND NOT EXISTS(SELECT 1 FROM public.mdm_ade_bridge_renewals r
           JOIN public.mdm_ade_bridge_authentications h ON h.challenge_sha256=r.challenge_sha256
           WHERE r.successor_certificate_sha256=e.renewal_certificate_sha256 AND r.challenge_sha256=e.challenge_sha256
             AND (r.device_channel_id,r.actual_enrolment_id) IS NOT DISTINCT FROM (e.device_channel_id,e.actual_enrolment_id)
             AND (h.device_channel_id,h.authentication_generation,h.certificate_sha256)
                 IS NOT DISTINCT FROM (r.device_channel_id,r.authentication_generation,e.initial_certificate_sha256)
             AND ((e.kind='renewed' AND e.current_certificate_sha256=r.predecessor_certificate_sha256)
               OR (e.kind='renewal-attached' AND e.current_certificate_sha256=r.successor_certificate_sha256
                 AND EXISTS(SELECT 1 FROM public.mdm_ade_bridge_events prior
                   WHERE prior.challenge_sha256=e.challenge_sha256 AND prior.revision=e.previous_revision
                     AND prior.current_certificate_sha256=r.predecessor_certificate_sha256)))))
    OR EXISTS(SELECT 1 FROM public.mdm_ade_bridge_admissions a JOIN public.mdm_ade_bridge_events e USING(challenge_sha256,revision) WHERE a.challenge_sha256=b.challenge_sha256 AND (e.kind NOT IN ('reserved','issued','authenticated','activated') OR a.checked_at<p.reserved_at OR a.checked_at>=p.pending_deadline OR NOT EXISTS(
       SELECT 1 FROM public.mdm_ade_sync_receipts s JOIN public.mdm_ade_sync_receipts base ON base.receipt_id=a.baseline_receipt_id JOIN public.mdm_ade_sync_receipts rb ON rb.receipt_id=a.readback_receipt_id JOIN public.mdm_ade_bridge_assignment_receipts ar ON ar.assignment_receipt_id=a.assignment_receipt_id JOIN public.mdm_ade_assignment_intents ai ON ai.intent_id=a.assignment_intent_id
       WHERE s.receipt_id=a.receipt_id AND s.server_id=p.server_id AND s.credential_version=p.credential_version::text AND s.baseline_receipt_id=base.receipt_id AND s.sync_started_at=a.sync_started_at AND s.sync_completed_at=a.sync_completed_at
         AND base.server_id=p.server_id AND base.credential_version=p.credential_version::text AND base.full_fetch AND rb.server_id=p.server_id AND rb.credential_version=p.credential_version::text AND rb.baseline_receipt_id=base.receipt_id
         AND ar.intent_id=ai.intent_id AND ar.server_id=p.server_id AND ar.credential_version=p.credential_version::text AND ar.serial_number=p.serial_number AND ar.profile_uuid=p.intended_profile_uuid AND ar.state='SUCCESS'
         AND ai.server_id=p.server_id AND ai.credential_version=p.credential_version::text AND ai.profile_uuid=p.intended_profile_uuid AND p.serial_number=ANY(ai.serials)))) THEN
  RAISE EXCEPTION 'incomplete bridge history';
 END IF;
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION check_mdm_ade_bridge_history() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER mdm_ade_bridge_history_origin AFTER INSERT ON mdm_ade_profile_provenance DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_mdm_ade_bridge_history();
CREATE CONSTRAINT TRIGGER mdm_ade_bridge_history_authentication AFTER INSERT ON mdm_ade_bridge_authentications DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_mdm_ade_bridge_history();
CREATE CONSTRAINT TRIGGER mdm_ade_bridge_history_renewal AFTER INSERT ON mdm_ade_bridge_renewals DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_mdm_ade_bridge_history();
CREATE CONSTRAINT TRIGGER mdm_ade_bridge_history_admission AFTER INSERT ON mdm_ade_bridge_admissions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_mdm_ade_bridge_history();
CREATE CONSTRAINT TRIGGER mdm_ade_bridge_history_event AFTER INSERT ON mdm_ade_bridge_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_mdm_ade_bridge_history();
CREATE CONSTRAINT TRIGGER mdm_ade_bridge_history_projection AFTER INSERT OR UPDATE ON mdm_ade_enrolment_bridges DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_mdm_ade_bridge_history();

REVOKE ALL ON mdm_ade_profile_provenance,mdm_ade_bridge_authentications,mdm_ade_bridge_renewals,mdm_ade_bridge_events,mdm_ade_bridge_admissions,mdm_ade_enrolment_bridges FROM PUBLIC,brewmdm_app,brewmdm_delivery,brewmdm_mdm_assets;
GRANT SELECT,INSERT ON mdm_ade_profile_provenance,mdm_ade_bridge_authentications,mdm_ade_bridge_renewals,mdm_ade_bridge_events,mdm_ade_bridge_admissions,mdm_ade_enrolment_bridges TO brewmdm_app;
GRANT UPDATE(revision,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,updated_at) ON mdm_ade_enrolment_bridges TO brewmdm_app;
-- No sequences, DELETE/TRUNCATE, dynamic SQL, SECURITY DEFINER, delivery/assets
-- reads, Owner role annotations or receipt-actor defaults are added here.

-- ADE provenance, observation history and current projections are conservative
-- sources, including negative witnesses and every new FK parent. Cohort writers
-- have no expected own writes to these relations; movement is never exempted.
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT source.name,array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM (VALUES ('mdm_ade_assignment_completions'),('mdm_ade_assignment_intents'),
 ('mdm_ade_bridge_admissions'),('mdm_ade_bridge_assignment_receipts'),
 ('mdm_ade_bridge_authentications'),('mdm_ade_bridge_events'),
 ('mdm_ade_bridge_observations'),('mdm_ade_bridge_readbacks'),
 ('mdm_ade_bridge_renewals'),('mdm_ade_enrolment_bridges'),
 ('mdm_ade_profile_provenance'),('mdm_ade_sync_attempts'),('mdm_ade_sync_receipts')) source(name)
 JOIN pg_index index_record ON index_record.indrelid=('public.'||source.name)::regclass AND index_record.indisprimary
 CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 GROUP BY source.name;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_assignment_completions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_assignment_completions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_assignment_intents FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_assignment_intents FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_admissions FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_admissions FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_assignment_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_assignment_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_authentications FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_authentications FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_events FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_events FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_observations FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_observations FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_readbacks FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_readbacks FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_bridge_renewals FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_bridge_renewals FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_enrolment_bridges FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_enrolment_bridges FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_profile_provenance FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_profile_provenance FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_sync_attempts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_sync_attempts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON mdm_ade_sync_receipts FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON mdm_ade_sync_receipts FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();

CREATE OR REPLACE FUNCTION lock_mdm_cohort_sources() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 LOCK TABLE public.device_custodian_assignments,public.device_fact_heads,public.device_fact_observations,public.device_group_memberships,public.device_group_revisions,public.device_group_rules,public.device_groups,public.device_homebrew_compliance_state,public.device_homebrew_inventory_current_packages,public.device_homebrew_inventory_heads,public.endpoint_liveness_runtime_policy,public.external_device_metadata_correlations,public.external_device_metadata_provider_configurations,public.external_device_metadata_records,public.external_device_metadata_snapshots,public.external_device_metadata_sync_runs,public.managed_endpoints,public.mdm_ade_assignment_completions,public.mdm_ade_assignment_intents,public.mdm_ade_bridge_admissions,public.mdm_ade_bridge_assignment_receipts,public.mdm_ade_bridge_authentications,public.mdm_ade_bridge_events,public.mdm_ade_bridge_observations,public.mdm_ade_bridge_readbacks,public.mdm_ade_bridge_renewals,public.mdm_ade_device_operations,public.mdm_ade_devices,public.mdm_ade_enrolment_bridges,public.mdm_ade_onboarding_attempts,public.mdm_ade_onboarding_candidates,public.mdm_ade_onboarding_head,public.mdm_ade_onboarding_key_custody,public.mdm_ade_onboarding_records,public.mdm_ade_profile_assignments,public.mdm_ade_profile_provenance,public.mdm_ade_profiles,public.mdm_ade_sync_attempts,public.mdm_ade_sync_receipts,public.mdm_ade_sync_state,public.mdm_ade_token_custody,public.mdm_agent_device_correlations,public.mdm_agent_package_deliveries,public.mdm_app_management_ownership,public.mdm_apps_books_assignments,public.mdm_apps_books_custody_events,public.mdm_apps_books_custody_heads,public.mdm_apps_books_custody_records,public.mdm_apps_books_job_assignments,public.mdm_apps_books_jobs,public.mdm_apps_books_notifications,public.mdm_apps_books_units,public.mdm_apps_books_webhook_auth_receipts,public.mdm_apps_books_webhook_eligibility,public.mdm_apps_books_webhook_endpoints,public.mdm_bootstrap_token_alarms,public.mdm_bootstrap_token_watches,public.mdm_certificate_auth_associations,public.mdm_cohort_desired_heads,public.mdm_cohort_desired_revisions,public.mdm_cohort_native_receipts,public.mdm_cohort_outbox,public.mdm_cohort_profile_roles,public.mdm_cohort_target_heads,public.mdm_command_queue_alarms,public.mdm_command_result_history,public.mdm_command_results,public.mdm_commands,public.mdm_correlation_resolutions,public.mdm_declaration_assets,public.mdm_declaration_assignments,public.mdm_declaration_operator_receipts,public.mdm_declaration_revisions,public.mdm_declaration_status_facts,public.mdm_declaration_status_ingest,public.mdm_declaration_status_reports,public.mdm_declarations,public.mdm_device_escrow,public.mdm_device_locations,public.mdm_devices,public.mdm_enrolment_declaration_manifests,public.mdm_enrolment_declarative_state,public.mdm_enrolment_device_facts,public.mdm_enrolment_queue,public.mdm_enrolment_retirement_receipts,public.mdm_enrolments,public.mdm_enterprise_application_deliveries,public.mdm_filevault_escrow_keys,public.mdm_filevault_prk_escrow,public.mdm_filevault_reveal_challenge_bindings,public.mdm_filevault_rotations,public.mdm_filevault_status,public.mdm_instance_credentials,public.mdm_inventory_facts,public.mdm_issued_access_rights,public.mdm_issued_access_rights_archive,public.mdm_issued_profile_identities,public.mdm_issued_profile_rights,public.mdm_layer_assignment_revisions,public.mdm_layer_assignments,public.mdm_layer_conflicts,public.mdm_layer_control,public.mdm_layer_control_receipts,public.mdm_layer_device_state,public.mdm_layer_enrolment_citations,public.mdm_layer_evaluations,public.mdm_layer_generation_entries,public.mdm_layer_group_priorities,public.mdm_layer_group_priority_revisions,public.mdm_layer_triggers,public.mdm_layer_units,public.mdm_profile_assignments,public.mdm_profile_command_ownership,public.mdm_profile_deliveries,public.mdm_profile_delivery_receipts,public.mdm_profile_document_payload_owners,public.mdm_profile_document_payloads,public.mdm_profile_document_profile_owners,public.mdm_profile_document_revisions,public.mdm_profile_documents,public.mdm_profile_intent_receipts,public.mdm_profile_issuance_receipts,public.mdm_profile_manifest_witnesses,public.mdm_profile_removal_receipts,public.mdm_profile_route_actions,public.mdm_profile_route_audit,public.mdm_profiles,public.mdm_push_custody,public.mdm_push_dispatch,public.mdm_push_onboarding_sessions,public.mdm_remote_operation_receipts,public.mdm_retired_device_channels,public.mdm_retired_profile_lineages,public.mdm_retirement_enrolments,public.mdm_retirement_identities,public.mdm_return_to_service_plans,public.mdm_return_to_service_wifi,public.mdm_scep_challenges,public.mdm_scep_identities,public.mdm_sealed_command_bodies,public.mdm_software_update_catalogue_snapshots,public.mdm_software_update_catalogue_state,public.mdm_users,public.policy_device_heads IN SHARE MODE NOWAIT;
END;
$$;
