-- brewmdm-migration: 041
-- from-digest: 8b956323587b9e32d3377cec7b70fc6ff1558470e383ed0c44a723487647b3eb
-- to-digest: 3bf54823256320ae132bb22bcbbb064d8a8b5070314f3831b49e62d794352ec5

-- Dedicated immutable ADE custody. No predecessor coordinate or legacy row is
-- rewritten, no source accessed, no active binding inferred by this fragment.
CREATE TABLE mdm_ade_onboarding_key_custody (
 key_id uuid PRIMARY KEY CHECK (key_id <> '00000000-0000-0000-0000-000000000000'),
 dek_generation integer NOT NULL CHECK (dek_generation=1),
 aad_version smallint NOT NULL CHECK (aad_version=1),
 nonce bytea NOT NULL CHECK (octet_length(nonce)=12),
 ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 65536),
 tag bytea NOT NULL CHECK (octet_length(tag)=16),
 created_at timestamptz NOT NULL
);
CREATE TABLE mdm_ade_onboarding_records (
 record_id uuid PRIMARY KEY CHECK (record_id <> '00000000-0000-0000-0000-000000000000'),
 record_kind text NOT NULL CHECK (record_kind IN ('intent','terminal')),
 intent_id uuid NOT NULL REFERENCES mdm_ade_onboarding_records(record_id),
 operation_digest text NOT NULL UNIQUE CHECK (operation_digest ~ '^[0-9a-f]{64}$'),
 dek_generation integer NOT NULL CHECK (dek_generation=1),
 aad_version smallint NOT NULL CHECK (aad_version=1),
 nonce bytea NOT NULL CHECK (octet_length(nonce)=12),
 ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 65536),
 tag bytea NOT NULL CHECK (octet_length(tag)=16),
 CHECK ((record_kind='intent' AND intent_id=record_id) OR (record_kind='terminal' AND intent_id<>record_id))
);
CREATE UNIQUE INDEX mdm_ade_onboarding_one_terminal ON mdm_ade_onboarding_records(intent_id) WHERE record_kind='terminal';
CREATE TABLE mdm_ade_onboarding_candidates (
 created_at timestamptz NOT NULL,
 candidate_id uuid PRIMARY KEY CHECK (candidate_id <> '00000000-0000-0000-0000-000000000000'),
 intent_id uuid NOT NULL REFERENCES mdm_ade_onboarding_records(record_id),
 operation_digest text NOT NULL UNIQUE CHECK (operation_digest ~ '^[0-9a-f]{64}$'),
 dek_generation integer NOT NULL CHECK (dek_generation=1),
 aad_version smallint NOT NULL CHECK (aad_version=1),
 nonce bytea NOT NULL CHECK (octet_length(nonce)=12),
 ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 65536),
 tag bytea NOT NULL CHECK (octet_length(tag)=16)
);
CREATE TABLE mdm_ade_onboarding_head (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 intent_id uuid NOT NULL REFERENCES mdm_ade_onboarding_records(record_id),
 terminal_id uuid REFERENCES mdm_ade_onboarding_records(record_id),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE mdm_ade_onboarding_attempts (
 attempt_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 attempt_kind text NOT NULL CHECK (attempt_kind IN ('start','validate')),
 session_id uuid CHECK (session_id <> '00000000-0000-0000-0000-000000000000'),
 attempted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK ((attempt_kind='start' AND session_id IS NULL) OR (attempt_kind='validate' AND session_id IS NOT NULL))
);
CREATE INDEX mdm_ade_onboarding_attempt_time ON mdm_ade_onboarding_attempts(attempt_kind,attempted_at);
REVOKE ALL ON mdm_ade_onboarding_key_custody,mdm_ade_onboarding_records,mdm_ade_onboarding_candidates,mdm_ade_onboarding_head,mdm_ade_onboarding_attempts FROM PUBLIC;
GRANT SELECT,INSERT ON mdm_ade_onboarding_key_custody,mdm_ade_onboarding_records,mdm_ade_onboarding_candidates,mdm_ade_onboarding_head,mdm_ade_onboarding_attempts TO brewmdm_app;
GRANT UPDATE (intent_id,terminal_id,updated_at) ON mdm_ade_onboarding_head TO brewmdm_app;

-- Preserve the current complete audit contracts rather than copying a stale
-- vocabulary. New events are closed and carry local IDs/reason classes only.
DO $$
DECLARE
 previous text;
 events text := '''mdm.ade.onboarding.started'',''mdm.ade.onboarding.candidate-validated'',''mdm.ade.onboarding.completed'',''mdm.ade.onboarding.abandoned'',''mdm.ade.onboarding.refused''';
 rule text;
BEGIN
 SELECT pg_get_expr(conbin,conrelid) INTO STRICT previous FROM pg_constraint WHERE conrelid='audit_events'::regclass AND conname='audit_events_event_type_check';
 EXECUTE 'ALTER TABLE audit_events DROP CONSTRAINT audit_events_event_type_check';
 EXECUTE 'ALTER TABLE audit_events ADD CONSTRAINT audit_events_event_type_check CHECK ('||previous||' OR event_type IN ('||events||'))';
 SELECT pg_get_expr(conbin,conrelid) INTO STRICT previous FROM pg_constraint WHERE conrelid='audit_events'::regclass AND conname='audit_events_check';
 rule := '(jsonb_typeof(data)=''object'' AND data ?& ARRAY[''sessionId'',''recordId'',''reason''] AND data - ARRAY[''sessionId'',''recordId'',''reason'']=''{}''::jsonb AND jsonb_typeof(data->''sessionId'')=''string'' AND jsonb_typeof(data->''recordId'')=''string'' AND data->>''sessionId'' ~ ''^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'' AND data->>''recordId'' ~ ''^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'' AND data->>''reason'' IN (''accepted'',''invalid-request'',''upload-invalid'',''stale'',''pending'',''server-change'',''acknowledgment-required'',''custody-unavailable'',''provider-unavailable'',''rate-limited''))';
 EXECUTE 'ALTER TABLE audit_events DROP CONSTRAINT audit_events_check';
 EXECUTE 'ALTER TABLE audit_events ADD CONSTRAINT audit_events_check CHECK (CASE WHEN event_type IN ('||events||') THEN '||rule||' ELSE '||previous||' END)';
 SELECT pg_get_expr(conbin,conrelid) INTO STRICT previous FROM pg_constraint WHERE conrelid='audit_events'::regclass AND conname='audit_events_actor_subject_check';
 EXECUTE 'ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_subject_check';
 EXECUTE 'ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_subject_check CHECK (CASE WHEN event_type IN ('||events||') THEN actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL AND subject_id::text=data->>''recordId'' ELSE '||previous||' END)';
END;
$$;
