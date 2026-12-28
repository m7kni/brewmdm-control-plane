-- brewmdm-migration: 330
-- from-digest: 3ff3566d3f790dcd6171cc0022f6371eeefd7b77b7eff64eddf858319f2e86d0
-- to-digest: 4e9208ab5691c0b1250c65258018129f7f657f0cdf753d206c0db6698074ca62
-- #337: Stop remaining batches on an operation campaign while letting
-- devices already running finish.
ALTER TABLE public.operation_campaigns
    DROP CONSTRAINT operation_campaigns_state_check,
    ADD CONSTRAINT operation_campaigns_state_check CHECK (state IN (
        'active', 'awaiting-promotion', 'halted', 'stopping', 'completed', 'cancelled'
    ));

ALTER TABLE public.operation_campaign_mutation_receipts
    DROP CONSTRAINT operation_campaign_mutation_receipts_action_check,
    ADD CONSTRAINT operation_campaign_mutation_receipts_action_check CHECK (action IN (
        'create', 'promote', 'cancel', 'stop-remaining'
    )),
    DROP CONSTRAINT operation_campaign_mutation_receipts_resulting_state_check,
    ADD CONSTRAINT operation_campaign_mutation_receipts_resulting_state_check CHECK (resulting_state IN (
        'active', 'awaiting-promotion', 'halted', 'stopping', 'completed', 'cancelled'
    ));

CREATE OR REPLACE FUNCTION public.reconcile_operation_campaign_after_target_terminal()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    open_states constant text[] := ARRAY['queued', 'offered', 'acknowledged', 'running'];
    failed_states constant text[] := ARRAY['failed', 'expired', 'target-authority-revoked'];
    finished_states constant text[] := failed_states || 'succeeded'::text;
    owning_campaign uuid;
    owning_stage bigint;
    campaign_state text;
    campaign_current_stage bigint;
    campaign_stage_count bigint;
    halt_ratio bigint;
    ratio_denominator bigint;
    failure_count bigint;
    eligible_terminal_count bigint;
    active_count bigint;
BEGIN
    IF OLD.state = NEW.state OR (OLD.state = ANY (open_states) AND NEW.state = ANY (open_states)) THEN
        RETURN NEW;
    END IF;

    SELECT child.campaign_id, child.stage_number
      INTO owning_campaign, owning_stage
      FROM public.operation_campaign_children AS child
     WHERE child.operation_id = NEW.operation_id;
    IF NOT FOUND THEN
        RETURN NEW;
    END IF;

    SELECT state, current_stage, stage_count,
           automatic_halt_failure_ratio_basis_points,
           staged_ratio_basis_points_denominator
      INTO campaign_state, campaign_current_stage, campaign_stage_count,
           halt_ratio, ratio_denominator
      FROM public.operation_campaigns
     WHERE id = owning_campaign
     FOR UPDATE;

    UPDATE public.operation_campaign_stages
       SET open_targets = open_targets
               + (NEW.state = ANY (open_states))::integer - (OLD.state = ANY (open_states))::integer,
           finished_targets = finished_targets
               + (NEW.state = ANY (finished_states))::integer - (OLD.state = ANY (finished_states))::integer,
           failed_targets = failed_targets
               + (NEW.state = ANY (failed_states))::integer - (OLD.state = ANY (failed_states))::integer
     WHERE campaign_id = owning_campaign AND stage_number = owning_stage
    RETURNING failed_targets, finished_targets, open_targets
      INTO failure_count, eligible_terminal_count, active_count;

    IF NEW.state = ANY (open_states) OR owning_stage <> campaign_current_stage THEN
        RETURN NEW;
    END IF;

    IF campaign_state = 'stopping' THEN
        IF active_count = 0 THEN
            UPDATE public.operation_campaigns
               SET state = 'cancelled', updated_at = clock_timestamp()
             WHERE id = owning_campaign AND state = 'stopping';
        END IF;
        RETURN NEW;
    END IF;

    IF campaign_state <> 'active' THEN
        RETURN NEW;
    END IF;

    IF eligible_terminal_count > 0
       AND failure_count * ratio_denominator >= eligible_terminal_count * halt_ratio THEN
        UPDATE public.operation_campaigns
           SET state = 'halted', updated_at = clock_timestamp()
         WHERE id = owning_campaign AND state = 'active';
    ELSIF active_count = 0 THEN
        UPDATE public.operation_campaigns
           SET state = CASE
                   WHEN campaign_current_stage = campaign_stage_count THEN 'completed'
                   ELSE 'awaiting-promotion'
               END,
               updated_at = clock_timestamp()
         WHERE id = owning_campaign AND state = 'active';
    END IF;
    RETURN NEW;
END;
$$;

INSERT INTO public.audit_event_types (event_type) VALUES
    ('operation.campaign.remaining-stopped');

ALTER TABLE public.audit_events
    ADD CONSTRAINT audit_events_operation_campaign_remaining_stopped_check CHECK (
        event_type <> 'operation.campaign.remaining-stopped' OR (
            actor_user_id IS NOT NULL
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL
            AND data = '{}'::jsonb
        ) IS TRUE
    ) NOT VALID;

-- Authorised Ubuntu 24.04 security updates (brewmdm-linux-agent#338).
CREATE TABLE public.ubuntu_security_update_devices (
    device_id uuid PRIMARY KEY REFERENCES public.managed_endpoints (id) ON DELETE CASCADE,
    runner_version text NOT NULL CHECK (runner_version <> ''),
    switch_state text NOT NULL CHECK (switch_state IN (
        'enabled', 'disabled-not-granted', 'disabled-stop-file'
    )),
    trust_state text NOT NULL CHECK (trust_state IN (
        'ready', 'key-missing', 'key-invalid', 'identity-unavailable', 'unsupported-host', 'state-damaged'
    )),
    key_epoch bigint CHECK (key_epoch IS NULL OR key_epoch > 0),
    key_fingerprint text CHECK (key_fingerprint IS NULL OR key_fingerprint <> ''),
    last_refusal text CHECK (last_refusal IS NULL OR last_refusal <> ''),
    reboot_required boolean,
    assessment_state text NOT NULL CHECK (assessment_state IN ('complete', 'stale', 'unavailable')),
    observation_id uuid,
    observed_at timestamptz CHECK (observed_at IS NULL OR isfinite(observed_at)),
    index_date timestamptz CHECK (index_date IS NULL OR isfinite(index_date)),
    index_expires_at timestamptz CHECK (index_expires_at IS NULL OR isfinite(index_expires_at)),
    assessment jsonb CHECK (assessment IS NULL OR jsonb_typeof(assessment) = 'object'),
    status_at timestamptz NOT NULL CHECK (isfinite(status_at)),
    last_polled_at timestamptz CHECK (last_polled_at IS NULL OR isfinite(last_polled_at)),
    CHECK (
        (trust_state = 'ready' AND key_epoch IS NOT NULL AND key_fingerprint IS NOT NULL)
        OR (trust_state <> 'ready' AND key_epoch IS NULL AND key_fingerprint IS NULL)
    ),
    CHECK (
        (assessment_state = 'complete'
            AND num_nulls(observation_id, observed_at, index_date, index_expires_at, assessment) = 0)
        OR (assessment_state <> 'complete'
            AND num_nonnulls(observation_id, observed_at, index_date, index_expires_at, assessment) = 0)
    )
);

CREATE TABLE public.ubuntu_security_update_requests (
    run_id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES public.managed_endpoints (id) ON DELETE CASCADE,
    observation_id uuid NOT NULL,
    index_expires_at timestamptz NOT NULL CHECK (isfinite(index_expires_at)),
    requested_by_user_id uuid NOT NULL REFERENCES public.users (id),
    agent_token_id uuid REFERENCES public.api_tokens (id),
    agent_use_id uuid REFERENCES public.api_token_audit_events (id),
    idempotency_key_digest bytea NOT NULL CHECK (octet_length(idempotency_key_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    packages jsonb NOT NULL CHECK (jsonb_typeof(packages) = 'array'),
    state text NOT NULL CHECK (state IN (
        'waiting-for-host',
        'delivered',
        'succeeded',
        'already-installed',
        'refused',
        'unavailable',
        'failed',
        'outcome-unknown',
        'expired',
        'closed',
        'cancelled'
    )),
    closed_reason text CHECK (closed_reason IS NULL OR (closed_reason = 'requester-ended' AND state = 'closed')),
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at) AND expires_at > created_at),
    signing_key_epoch bigint CHECK (signing_key_epoch IS NULL OR signing_key_epoch > 0),
    device_key_sha256 bytea CHECK (device_key_sha256 IS NULL OR octet_length(device_key_sha256) = 32),
    issued_at timestamptz CHECK (issued_at IS NULL OR isfinite(issued_at)),
    delivered_at timestamptz CHECK (delivered_at IS NULL OR isfinite(delivered_at)),
    payload bytea,
    payload_digest bytea CHECK (payload_digest IS NULL OR octet_length(payload_digest) = 32),
    signature text CHECK (signature IS NULL OR signature <> ''),
    refusal_reason text CHECK (refusal_reason IS NULL OR refusal_reason <> ''),
    started_at timestamptz CHECK (started_at IS NULL OR isfinite(started_at)),
    finished_at timestamptz CHECK (finished_at IS NULL OR isfinite(finished_at)),
    reboot_required_before boolean,
    reboot_required_after boolean,
    dpkg_exit_code smallint CHECK (dpkg_exit_code IS NULL OR dpkg_exit_code BETWEEN 0 AND 255),
    package_outcomes jsonb CHECK (package_outcomes IS NULL OR jsonb_typeof(package_outcomes) = 'array'),
    result_digest bytea CHECK (result_digest IS NULL OR octet_length(result_digest) = 32),
    result_received_at timestamptz CHECK (result_received_at IS NULL OR isfinite(result_received_at)),
    UNIQUE (device_id, idempotency_key_digest),
    CHECK ((agent_token_id IS NULL) = (agent_use_id IS NULL)),
    CHECK (
        (delivered_at IS NULL
            AND num_nonnulls(signing_key_epoch, device_key_sha256, issued_at, payload_digest) = 0)
        OR (delivered_at IS NOT NULL
            AND num_nulls(signing_key_epoch, device_key_sha256, issued_at, payload_digest) = 0)
    ),
    CHECK ((payload IS NULL) = (signature IS NULL)),
    CHECK (state <> 'delivered' OR (payload IS NOT NULL AND signature IS NOT NULL AND delivered_at IS NOT NULL)),
    CHECK ((state IN ('refused', 'unavailable')) = (refusal_reason IS NOT NULL))
);

CREATE UNIQUE INDEX ubuntu_security_update_requests_active_idx
    ON public.ubuntu_security_update_requests (device_id)
    WHERE state IN ('waiting-for-host', 'delivered');

CREATE INDEX ubuntu_security_update_requests_device_created_idx
    ON public.ubuntu_security_update_requests (device_id, created_at DESC, run_id DESC);

CREATE INDEX ubuntu_security_update_requests_created_idx
    ON public.ubuntu_security_update_requests (created_at DESC, run_id DESC);

CREATE INDEX ubuntu_security_update_requests_open_expires_idx
    ON public.ubuntu_security_update_requests (expires_at)
    WHERE state IN ('waiting-for-host', 'delivered');

REVOKE ALL ON public.ubuntu_security_update_devices, public.ubuntu_security_update_requests FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON public.ubuntu_security_update_devices TO brewmdm_app;
GRANT SELECT, INSERT ON public.ubuntu_security_update_requests TO brewmdm_app;
GRANT UPDATE (
    state,
    closed_reason,
    signing_key_epoch,
    device_key_sha256,
    issued_at,
    delivered_at,
    payload,
    payload_digest,
    signature,
    refusal_reason,
    started_at,
    finished_at,
    reboot_required_before,
    reboot_required_after,
    dpkg_exit_code,
    package_outcomes,
    result_digest,
    result_received_at
) ON public.ubuntu_security_update_requests TO brewmdm_app;

INSERT INTO public.audit_event_types (event_type) VALUES
    ('ubuntu.security-update.cancelled'),
    ('ubuntu.security-update.closed'),
    ('ubuntu.security-update.completed'),
    ('ubuntu.security-update.delivered'),
    ('ubuntu.security-update.expired'),
    ('ubuntu.security-update.requested');

ALTER TABLE public.audit_events
    ADD CONSTRAINT audit_events_ubuntu_security_update_check CHECK (
        CASE
            WHEN event_type NOT IN (
                'ubuntu.security-update.requested',
                'ubuntu.security-update.delivered',
                'ubuntu.security-update.completed',
                'ubuntu.security-update.cancelled',
                'ubuntu.security-update.closed',
                'ubuntu.security-update.expired'
            ) THEN true
            WHEN jsonb_typeof(data) <> 'object' THEN false
            ELSE (
                actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'deviceId') = 'string'
                AND (data->>'deviceId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND (data->>'deviceId') <> '00000000-0000-0000-0000-000000000000'
                AND CASE event_type
                    WHEN 'ubuntu.security-update.requested' THEN
                        actor_user_id IS NOT NULL
                        AND data ?& ARRAY['schemaVersion', 'deviceId', 'observationId', 'packageCount']
                        AND data - ARRAY['schemaVersion', 'deviceId', 'observationId', 'packageCount', 'agentUseId'] = '{}'::jsonb
                        AND jsonb_typeof(data->'observationId') = 'string'
                        AND (data->>'observationId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        AND (data->>'observationId') <> '00000000-0000-0000-0000-000000000000'
                        AND jsonb_typeof(data->'packageCount') = 'number'
                        AND (data->>'packageCount') ~ '^[1-9][0-9]*$'
                        AND (
                            NOT data ? 'agentUseId'
                            OR (
                                jsonb_typeof(data->'agentUseId') = 'string'
                                AND (data->>'agentUseId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                                AND (data->>'agentUseId') <> '00000000-0000-0000-0000-000000000000'
                            )
                        )
                    WHEN 'ubuntu.security-update.delivered' THEN
                        actor_user_id IS NULL
                        AND data ?& ARRAY['schemaVersion', 'deviceId', 'signingKeyEpoch']
                        AND data - ARRAY['schemaVersion', 'deviceId', 'signingKeyEpoch'] = '{}'::jsonb
                        AND jsonb_typeof(data->'signingKeyEpoch') = 'number'
                        AND (data->>'signingKeyEpoch') ~ '^[1-9][0-9]*$'
                    WHEN 'ubuntu.security-update.completed' THEN
                        actor_user_id IS NULL
                        AND data ?& ARRAY['schemaVersion', 'deviceId', 'outcome']
                        AND data - ARRAY['schemaVersion', 'deviceId', 'outcome', 'refusalReason'] = '{}'::jsonb
                        AND jsonb_typeof(data->'outcome') = 'string'
                        AND data->>'outcome' IN (
                            'succeeded',
                            'already-installed',
                            'refused',
                            'unavailable',
                            'failed',
                            'outcome-unknown'
                        )
                        AND CASE
                            WHEN data->>'outcome' IN ('refused', 'unavailable') THEN
                                jsonb_typeof(data->'refusalReason') = 'string'
                                AND data->>'refusalReason' <> ''
                            ELSE
                                NOT data ? 'refusalReason'
                        END
                    WHEN 'ubuntu.security-update.cancelled' THEN
                        actor_user_id IS NOT NULL
                        AND data ?& ARRAY['schemaVersion', 'deviceId']
                        AND data - ARRAY['schemaVersion', 'deviceId', 'agentUseId'] = '{}'::jsonb
                        AND (
                            NOT data ? 'agentUseId'
                            OR (
                                jsonb_typeof(data->'agentUseId') = 'string'
                                AND (data->>'agentUseId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                                AND (data->>'agentUseId') <> '00000000-0000-0000-0000-000000000000'
                            )
                        )
                    WHEN 'ubuntu.security-update.closed' THEN
                        actor_user_id IS NULL
                        AND data ?& ARRAY['schemaVersion', 'deviceId', 'reason']
                        AND data - ARRAY['schemaVersion', 'deviceId', 'reason'] = '{}'::jsonb
                        AND data->>'reason' = 'requester-ended'
                    WHEN 'ubuntu.security-update.expired' THEN
                        actor_user_id IS NULL
                        AND data ?& ARRAY['schemaVersion', 'deviceId', 'reason']
                        AND data - ARRAY['schemaVersion', 'deviceId', 'reason'] = '{}'::jsonb
                        AND data->>'reason' = 'window-expired'
                END
            ) IS TRUE
        END
    ) NOT VALID;
