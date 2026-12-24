-- brewmdm-migration: 296
-- from-digest: 7164fd620500a5416a97eab43bc50d268f17b8bf06d9e5222572101ff0cd03a2
-- to-digest: 7d22ac98bfd589e66f1a9d3be3db1f2bbf68d41703339e5ca1e53c70ff515851
-- Signed script work: what each Mac may run now, and what it reported. The server
-- writes these tables only through the script work routes. Nothing here changes
-- a stored policy, permit or attempt.

-- A root script is stored before anything may author one. The library still
-- refuses the context; only the rule on the column is widened.
ALTER TABLE public.managed_script_revisions
    DROP CONSTRAINT managed_script_revisions_execution_context_check,
    ADD CONSTRAINT managed_script_revisions_execution_context_check
    CHECK (execution_context IN ('coordinator-root', 'signed-in-user', 'daemon-non-root', 'root'));

-- Who an attribute script runs as. It is null until an administrator chooses,
-- and a script without a choice is never signed.
ALTER TABLE public.custom_attribute_scripts
    ADD COLUMN run_as text CHECK (run_as IN ('root', 'signed-in-user')),
    ADD CONSTRAINT custom_attribute_scripts_run_as_body_check CHECK (run_as IS NULL OR body IS NOT NULL);

-- One current document for each Mac. A newer one clears the payload and the
-- signature of the last, so script text is stored once for each Mac.
CREATE TABLE public.script_work_documents (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES public.managed_endpoints (id) ON DELETE CASCADE,
    issued_at timestamptz NOT NULL CHECK (isfinite(issued_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at) AND expires_at > issued_at),
    signed_at timestamptz NOT NULL CHECK (isfinite(signed_at)),
    signing_key_epoch bigint NOT NULL CHECK (signing_key_epoch > 0),
    device_key_sha256 bytea NOT NULL CHECK (octet_length(device_key_sha256) = 32),
    content_digest bytea NOT NULL CHECK (octet_length(content_digest) = 32),
    payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
    left_out uuid[] NOT NULL,
    payload bytea,
    signature text,
    superseded_at timestamptz CHECK (superseded_at IS NULL OR isfinite(superseded_at)),
    UNIQUE (device_id, issued_at),
    UNIQUE (id, device_id),
    CHECK ((superseded_at IS NULL) = (payload IS NOT NULL) AND (payload IS NULL) = (signature IS NULL))
);
CREATE UNIQUE INDEX script_work_documents_current_idx ON public.script_work_documents (device_id) WHERE superseded_at IS NULL;
CREATE INDEX script_work_documents_signed_idx ON public.script_work_documents (signed_at);

-- What a document allowed, without script text or parameter values.
CREATE TABLE public.script_work_entries (
    document_id uuid NOT NULL REFERENCES public.script_work_documents (id) ON DELETE CASCADE,
    entry_id uuid NOT NULL,
    script_id uuid NOT NULL,
    script_revision bigint NOT NULL CHECK (script_revision > 0),
    purpose text NOT NULL CHECK (purpose IN ('library', 'attribute', 'package')),
    trigger_kind text NOT NULL CHECK (trigger_kind IN ('assignment', 'run-now', 'retry', 'package')),
    run_as text NOT NULL CHECK (run_as IN ('root', 'signed-in-user')),
    once boolean NOT NULL,
    not_after timestamptz NOT NULL CHECK (isfinite(not_after)),
    definition_id uuid,
    value_type text,
    PRIMARY KEY (document_id, entry_id),
    CHECK ((purpose = 'attribute') = (definition_id IS NOT NULL) AND (definition_id IS NULL) = (value_type IS NULL))
);

-- One reported run. spent marks the answer to an entry that may run only once,
-- so a second answer is refused. An assignment's spent row outlives its output:
-- expiry clears the record, output and document and keeps the rest.
CREATE TABLE public.script_work_runs (
    run_id uuid NOT NULL,
    device_id uuid NOT NULL REFERENCES public.managed_endpoints (id) ON DELETE CASCADE,
    document_id uuid,
    entry_id uuid NOT NULL,
    script_id uuid NOT NULL,
    script_revision bigint NOT NULL CHECK (script_revision > 0),
    purpose text NOT NULL CHECK (purpose IN ('library', 'attribute', 'package')),
    trigger_kind text NOT NULL CHECK (trigger_kind IN ('assignment', 'run-now', 'retry', 'package')),
    run_as text NOT NULL CHECK (run_as IN ('root', 'signed-in-user')),
    spent boolean NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('exited', 'signalled', 'timed-out', 'interrupted', 'interpreter-unavailable', 'start-failed', 'not-started')),
    exit_code smallint,
    signal smallint,
    started_at timestamptz CHECK (started_at IS NULL OR isfinite(started_at)),
    finished_at timestamptz CHECK (finished_at IS NULL OR isfinite(finished_at)),
    may_still_be_running boolean NOT NULL,
    stdout_text text,
    stdout_truncated boolean,
    stderr_text text,
    stderr_truncated boolean,
    record bytea,
    record_digest bytea NOT NULL CHECK (octet_length(record_digest) = 32),
    received_at timestamptz NOT NULL CHECK (isfinite(received_at)),
    expired_at timestamptz CHECK (expired_at IS NULL OR isfinite(expired_at)),
    PRIMARY KEY (device_id, run_id),
    FOREIGN KEY (document_id, device_id) REFERENCES public.script_work_documents (id, device_id) ON DELETE CASCADE,
    FOREIGN KEY (document_id, entry_id) REFERENCES public.script_work_entries (document_id, entry_id) ON DELETE CASCADE,
    CHECK ((outcome = 'exited') = (exit_code IS NOT NULL)),
    CHECK ((outcome = 'signalled') = (signal IS NOT NULL)),
    CHECK ((outcome = 'not-started') = (started_at IS NULL) AND (started_at IS NULL) = (finished_at IS NULL)),
    CHECK (NOT spent OR outcome <> 'not-started'),
    CHECK (CASE WHEN expired_at IS NULL
        THEN num_nulls(document_id, record, stdout_text, stdout_truncated, stderr_text, stderr_truncated) = 0
        ELSE spent AND num_nonnulls(document_id, record, stdout_text, stdout_truncated, stderr_text, stderr_truncated) = 0 END)
);
CREATE UNIQUE INDEX script_work_runs_spent_idx ON public.script_work_runs (device_id, entry_id, script_revision) WHERE spent;
CREATE INDEX script_work_runs_device_script_idx ON public.script_work_runs (device_id, script_id, script_revision, received_at DESC);
CREATE INDEX script_work_runs_script_idx ON public.script_work_runs (script_id, received_at DESC);
CREATE INDEX script_work_runs_document_idx ON public.script_work_runs (document_id);
CREATE INDEX script_work_runs_expiry_idx ON public.script_work_runs (received_at) WHERE expired_at IS NULL;

-- Whether a Mac can run scripts: when it last asked, and what its runner said.
CREATE TABLE public.script_work_devices (
    device_id uuid PRIMARY KEY REFERENCES public.managed_endpoints (id) ON DELETE CASCADE,
    last_requested_at timestamptz CHECK (last_requested_at IS NULL OR isfinite(last_requested_at)),
    status jsonb CHECK (status IS NULL OR jsonb_typeof(status) = 'object'),
    status_at timestamptz CHECK (status_at IS NULL OR isfinite(status_at)),
    CHECK ((status IS NULL) = (status_at IS NULL))
);

REVOKE ALL ON public.script_work_documents, public.script_work_entries, public.script_work_runs, public.script_work_devices FROM PUBLIC;
GRANT SELECT, INSERT ON public.script_work_documents, public.script_work_entries, public.script_work_runs, public.script_work_devices TO brewmdm_app;
GRANT UPDATE (payload, signature, superseded_at) ON public.script_work_documents TO brewmdm_app;
GRANT UPDATE (document_id, record, stdout_text, stdout_truncated, stderr_text, stderr_truncated, expired_at) ON public.script_work_runs TO brewmdm_app;
GRANT UPDATE (last_requested_at, status, status_at) ON public.script_work_devices TO brewmdm_app;
GRANT DELETE ON public.script_work_documents, public.script_work_runs TO brewmdm_app;
