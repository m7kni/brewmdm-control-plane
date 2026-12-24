-- Pre-authorised enrolment Owner aggregate and audit vocabulary.
CREATE TABLE preauthorized_enrollment_authorizations (
    id uuid PRIMARY KEY,
    mint_batch_id uuid NOT NULL,
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity (instance_id) ON DELETE RESTRICT,
    lookup_key_version smallint NOT NULL CHECK (lookup_key_version > 0),
    lookup_mac bytea NOT NULL CHECK (octet_length(lookup_mac) = 32),
    minted_by_user_id uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    -- Immutable mint provenance outlives the transient browser session row.
    -- Mint verifies the live Owner session in the same transaction before insert.
    minted_by_session_id uuid NOT NULL,
    platform text NOT NULL DEFAULT 'macos' CHECK (platform = 'macos'),
    device_identity_custody text NOT NULL DEFAULT 'system-keychain-root-helper/v1'
        CHECK (device_identity_custody = 'system-keychain-root-helper/v1'),
    endpoint_update_variant text NOT NULL CHECK (endpoint_update_variant IN ('test', 'production')),
    placement text CHECK (
        placement IS NULL OR (
            octet_length(placement) BETWEEN 1 AND 256
            AND placement !~ U&'[\0001-\001F\007F-\009F]'
        )
    ),
    target_group_id uuid NOT NULL REFERENCES device_groups (id) ON DELETE RESTRICT,
    expires_at timestamptz NOT NULL,
    generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
    maximum_uses smallint NOT NULL DEFAULT 1 CHECK (maximum_uses = 1),
    use_count smallint NOT NULL DEFAULT 0 CHECK (use_count BETWEEN 0 AND maximum_uses),
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'reserved', 'consumed', 'revoked', 'expired')),
    bound_device_key_fingerprint bytea,
    bound_at timestamptz,
    reserved_at timestamptz,
    consumed_at timestamptz,
    revoked_at timestamptz,
    revoked_by_user_id uuid REFERENCES users (id) ON DELETE RESTRICT,
    expired_at timestamptz,
    created_at timestamptz NOT NULL,
    UNIQUE (instance_id, lookup_key_version, lookup_mac),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '86400 seconds'),
    CHECK ((bound_device_key_fingerprint IS NULL AND bound_at IS NULL)
        OR (bound_device_key_fingerprint IS NOT NULL AND octet_length(bound_device_key_fingerprint) = 32
            AND bound_at IS NOT NULL AND bound_at >= created_at)),
    CHECK (reserved_at IS NULL OR reserved_at >= created_at),
    CHECK (consumed_at IS NULL OR consumed_at >= created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at),
    CHECK (expired_at IS NULL OR expired_at >= created_at),
    CHECK (
        (state = 'active' AND use_count = 0 AND reserved_at IS NULL AND consumed_at IS NULL
            AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NULL)
        OR (state = 'reserved' AND use_count = 0 AND reserved_at IS NOT NULL AND consumed_at IS NULL
            AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NULL)
        OR (state = 'consumed' AND use_count = 1 AND reserved_at IS NOT NULL AND consumed_at IS NOT NULL
            AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NULL)
        OR (state = 'revoked' AND use_count = 0 AND consumed_at IS NULL
            AND revoked_at IS NOT NULL AND revoked_by_user_id IS NOT NULL AND expired_at IS NULL)
        OR (state = 'expired' AND use_count = 0 AND consumed_at IS NULL
            AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND expired_at IS NOT NULL)
    )
);

CREATE INDEX preauthorized_enrollment_authorizations_list_idx
    ON preauthorized_enrollment_authorizations (created_at DESC, id DESC);
CREATE INDEX preauthorized_enrollment_authorizations_mint_batch_idx
    ON preauthorized_enrollment_authorizations (mint_batch_id);
CREATE INDEX preauthorized_enrollment_authorizations_expiry_idx
    ON preauthorized_enrollment_authorizations (expires_at, id)
    WHERE state IN ('active', 'reserved');
CREATE INDEX preauthorized_enrollment_authorizations_group_idx
    ON preauthorized_enrollment_authorizations (target_group_id, created_at DESC, id DESC);
CREATE INDEX preauthorized_enrollment_authorizations_bound_key_idx
    ON preauthorized_enrollment_authorizations (bound_device_key_fingerprint)
    WHERE bound_device_key_fingerprint IS NOT NULL;

REVOKE ALL ON preauthorized_enrollment_authorizations FROM PUBLIC;
GRANT SELECT, INSERT ON preauthorized_enrollment_authorizations TO brewmdm_app;
GRANT UPDATE (generation, use_count, state, bound_device_key_fingerprint, bound_at,
    reserved_at, consumed_at, revoked_at, revoked_by_user_id, expired_at)
    ON preauthorized_enrollment_authorizations TO brewmdm_app;

ALTER TABLE audit_events
    DROP CONSTRAINT audit_events_event_type_check;

ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_event_type_check CHECK (event_type IN (
        'foundation.started', 'user.bootstrapped', 'user.authenticated', 'credential.disabled',
        'recovery.session.created', 'recovery.address.registered', 'recovery.address.changed',
        'recovery.token.issued', 'recovery.token.consumed', 'recovery.token.failed',
        'recovery.request.unknown', 'development.authentication.used', 'device.enrollment.approved',
        'device.enrollment.rejected', 'device.enrollment.completed', 'device.authentication.anomaly',
        'device.key.rotated', 'device.authority.revoked', 'device.retirement.completed',
        'device.update-ring.assigned', 'device.stopped-reporting', 'diagnostics.levels.changed',
        'homebrew-inventory-observation-accepted', 'homebrew.containment-recorded',
        'homebrew.containment-violation', 'policy.activated', 'retention.maintenance.completed',
        'retention.policy.changed', 'invitation.created', 'invitation.accepted', 'operation.created',
        'operation.cancelled', 'operation.schedule.created', 'operation.schedule.cancelled',
        'operation.schedule.materialized', 'operation.schedule.failed', 'operation.schedule.expired',
        'operation.target.terminal', 'operation.target.dead-lettered', 'export.materialized',
        'homebrew.mirror-assignment.published',
        'user.role.changed', 'user.disabled', 'user.reinstated', 'user.removed', 'export.downloaded',
        'sensitive.value.read', 'onboarding.dismissed', 'mdm.push.token-dead',
        'mdm.enrolment.inactive', 'mdm.push.routing-failure', 'mdm.push-certificate.expiring',
        'mdm.push-certificate.rejected', 'mdm.bootstrap-token.missing', 'mdm.profile-removal.requested',
        'mdm.declaration.saved', 'mdm.declaration.assigned', 'mdm.declaration.unassigned',
        'mdm.declarative.enablement-requested',
        'device.enrollment.preauthorization.minted',
        'device.enrollment.preauthorization.listed',
        'device.enrollment.preauthorization.revoked',
        'device.enrollment.preauthorization.mint-refused',
        'device.enrollment.preauthorization.list-refused',
        'device.enrollment.preauthorization.revoke-refused'
    ));

ALTER TABLE audit_events
    DROP CONSTRAINT audit_events_check;

ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_check CHECK (
        (
            event_type NOT IN ('mdm.declaration.saved', 'mdm.declaration.assigned', 'mdm.declaration.unassigned', 'mdm.declarative.enablement-requested', 'device.enrollment.preauthorization.minted', 'device.enrollment.preauthorization.listed', 'device.enrollment.preauthorization.revoked', 'device.enrollment.preauthorization.mint-refused', 'device.enrollment.preauthorization.list-refused', 'device.enrollment.preauthorization.revoke-refused')
            AND (
        (data = '{}'::jsonb AND event_type NOT IN ('development.authentication.used', 'device.authentication.anomaly', 'device.retirement.completed', 'device.update-ring.assigned', 'diagnostics.levels.changed', 'homebrew-inventory-observation-accepted', 'homebrew.containment-recorded', 'homebrew.containment-violation', 'retention.maintenance.completed', 'retention.policy.changed', 'invitation.created', 'invitation.accepted', 'operation.schedule.materialized', 'operation.schedule.failed', 'operation.schedule.expired', 'operation.target.terminal', 'operation.target.dead-lettered', 'mdm.enrolment.inactive', 'mdm.push.routing-failure', 'mdm.push-certificate.expiring', 'mdm.push-certificate.rejected', 'mdm.bootstrap-token.missing', 'mdm.profile-removal.requested'))
        OR (
            event_type = 'development.authentication.used'
            AND jsonb_typeof(data) = 'object'
            AND data ? 'outcome'
            AND data - 'outcome' = '{}'::jsonb
            AND jsonb_typeof(data->'outcome') = 'string'
            AND data->>'outcome' IN ('accepted', 'refused')
        )
        OR (
            event_type = 'device.authentication.anomaly'
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['schemaVersion', 'anomalyClass', 'ceremony', 'expected', 'observed', 'disposition', 'deviceId', 'keyId', 'challengeId', 'operationId']
            AND data - ARRAY['schemaVersion', 'anomalyClass', 'ceremony', 'expected', 'observed', 'disposition', 'deviceId', 'keyId', 'challengeId', 'operationId'] = '{}'::jsonb
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'deviceId') = 'string'
            AND ((data->>'deviceId')::uuid)::text = data->>'deviceId'
            AND (data->>'deviceId')::uuid = subject_id
            AND jsonb_typeof(data->'keyId') = 'string'
            AND ((data->>'keyId')::uuid)::text = data->>'keyId'
            AND (
                (
                    data->>'anomalyClass' = 'session-challenge-unbound'
                    AND data->>'ceremony' = 'device-session'
                    AND data->>'expected' = 'challenge-bound-to-device-key'
                    AND data->>'observed' = 'challenge-not-bound-to-device-key'
                )
                OR (
                    data->>'anomalyClass' = 'session-challenge-terminal'
                    AND data->>'ceremony' = 'device-session'
                    AND data->>'expected' = 'challenge-pending'
                    AND data->>'observed' = 'challenge-terminal'
                )
                OR (
                    data->>'anomalyClass' = 'session-challenge-expired'
                    AND data->>'ceremony' = 'device-session'
                    AND data->>'expected' = 'challenge-unexpired'
                    AND data->>'observed' = 'challenge-expired'
                )
                OR (
                    data->>'anomalyClass' = 'session-challenge-state-invalid'
                    AND data->>'ceremony' = 'device-session'
                    AND data->>'expected' = 'challenge-state-valid'
                    AND data->>'observed' = 'challenge-state-invalid'
                )
                OR (
                    data->>'anomalyClass' = 'session-proof-verification-failed'
                    AND data->>'ceremony' = 'device-session'
                    AND data->>'expected' = 'proof-valid'
                    AND data->>'observed' = 'proof-invalid'
                )
                OR (
                    data->>'anomalyClass' = 'rotation-current-proof-verification-failed'
                    AND data->>'ceremony' = 'device-key-rotation'
                    AND data->>'expected' = 'current-key-proof-valid'
                    AND data->>'observed' = 'current-key-proof-invalid'
                )
                OR (
                    data->>'anomalyClass' = 'rotation-proposed-proof-verification-failed'
                    AND data->>'ceremony' = 'device-key-rotation'
                    AND data->>'expected' = 'proposed-key-proof-valid'
                    AND data->>'observed' = 'proposed-key-proof-invalid'
                )
                OR (
                    data->>'anomalyClass' = 'rotation-proofs-verification-failed'
                    AND data->>'ceremony' = 'device-key-rotation'
                    AND data->>'expected' = 'current-and-proposed-key-proofs-valid'
                    AND data->>'observed' = 'current-and-proposed-key-proofs-invalid'
                )
            )
            AND data->>'disposition' IN ('refused', 'tolerated')
            AND (data->>'disposition' <> 'tolerated' OR data->>'anomalyClass' = 'session-challenge-expired')
            AND (
                (
                    data->>'ceremony' = 'device-session'
                    AND jsonb_typeof(data->'challengeId') = 'string'
                    AND ((data->>'challengeId')::uuid)::text = data->>'challengeId'
                    AND data->'operationId' = 'null'::jsonb
                )
                OR (
                    data->>'ceremony' = 'device-key-rotation'
                    AND jsonb_typeof(data->'operationId') = 'string'
                    AND ((data->>'operationId')::uuid)::text = data->>'operationId'
                    AND data->'challengeId' = 'null'::jsonb
                )
            )
        )
        OR (
            event_type = 'device.retirement.completed'
            AND jsonb_typeof(data) = 'object'
            AND data ? 'retiredCount'
            AND data - 'retiredCount' = '{}'::jsonb
            AND jsonb_typeof(data->'retiredCount') = 'number'
            AND (data->>'retiredCount')::bigint > 0
        )
        OR (
            event_type = 'device.update-ring.assigned'
            AND jsonb_typeof(data) = 'object'
            AND data ? 'ring'
            AND data - 'ring' = '{}'::jsonb
            AND jsonb_typeof(data->'ring') = 'string'
            AND data->>'ring' IN ('canary', 'early', 'broad')
        )
        OR (
            event_type = 'diagnostics.levels.changed'
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['scope', 'mutation']
            AND data - ARRAY['scope', 'mutation'] = '{}'::jsonb
            AND jsonb_typeof(data->'scope') = 'string'
            AND jsonb_typeof(data->'mutation') = 'string'
            AND data->>'mutation' IN ('set', 'cleared')
            AND (
                (data->>'scope' = 'fleet' AND subject_id IS NULL)
                OR (data->>'scope' IN ('device', 'group') AND subject_id IS NOT NULL)
            )
        )
        OR (
            event_type = 'homebrew-inventory-observation-accepted'
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['schemaVersion', 'receiptId', 'collectedAt', 'acceptedAt', 'projectionOutcome']
            AND data - ARRAY['schemaVersion', 'receiptId', 'collectedAt', 'acceptedAt', 'projectionOutcome'] = '{}'::jsonb
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'receiptId') = 'string'
            AND (data->>'receiptId')::uuid IS NOT NULL
            AND jsonb_typeof(data->'collectedAt') = 'string'
            AND (data->>'collectedAt')::timestamptz IS NOT NULL
            AND jsonb_typeof(data->'acceptedAt') = 'string'
            AND (data->>'acceptedAt')::timestamptz = occurred_at
            AND jsonb_typeof(data->'projectionOutcome') = 'string'
            AND data->>'projectionOutcome' IN ('baseline', 'advanced-changed', 'advanced-unchanged', 'out-of-order')
        )
        OR (
            event_type IN ('homebrew.containment-recorded', 'homebrew.containment-violation')
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['executionId', 'outcome']
            AND data - ARRAY['executionId', 'outcome'] = '{}'::jsonb
            AND jsonb_typeof(data->'executionId') = 'string'
            AND (data->>'executionId')::uuid IS NOT NULL
            AND jsonb_typeof(data->'outcome') = 'string'
            AND (
                (event_type = 'homebrew.containment-violation'
                    AND data->>'outcome' IN ('containment-breach', 'containment-unknown'))
                OR
                (event_type = 'homebrew.containment-recorded' AND data->>'outcome' IN (
                    'policy-unavailable-or-corrupt',
                    'target-denied',
                    'prediction-unavailable-or-ambiguous',
                    'predicted-member-denied',
                    'pre-state-changed',
                    'executed-contained',
                    'executed-with-admitted-divergence',
                    'execution-failed-contained'
                ))
            )
        )
        OR (
            event_type = 'retention.maintenance.completed'
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['schemaVersion', 'runId', 'class', 'cutoffAt', 'affectedCount', 'completedAt']
            AND data - ARRAY['schemaVersion', 'runId', 'class', 'cutoffAt', 'affectedCount', 'completedAt'] = '{}'::jsonb
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'runId') = 'string'
            AND ((data->>'runId')::uuid)::text = data->>'runId'
            AND jsonb_typeof(data->'class') = 'string'
            AND data->>'class' IN ('raw-inventory-evidence', 'normalized-inventory-history', 'audit-events', 'transient-auth-device-state', 'command-output', 'operation-delivery-attempts', 'operations')
            AND jsonb_typeof(data->'cutoffAt') = 'string'
            AND data->>'cutoffAt' ~ 'Z$'
            AND (data->>'cutoffAt')::timestamptz IS NOT NULL
            AND jsonb_typeof(data->'affectedCount') = 'number'
            AND (data->>'affectedCount')::bigint >= 0
            AND jsonb_typeof(data->'completedAt') = 'string'
            AND data->>'completedAt' ~ 'Z$'
            AND (data->>'completedAt')::timestamptz = occurred_at
            AND (data->>'cutoffAt')::timestamptz <= (data->>'completedAt')::timestamptz
        )
        OR (
            event_type = 'retention.policy.changed'
            AND jsonb_typeof(data) = 'object'
            AND data ? 'revision'
            AND data - 'revision' = '{}'::jsonb
            AND jsonb_typeof(data->'revision') = 'number'
            AND (data->>'revision')::numeric = trunc((data->>'revision')::numeric)
            AND (data->>'revision')::numeric BETWEEN 1 AND 18446744073709551615
        )
        OR (
            event_type = 'invitation.created'
            AND jsonb_typeof(data) = 'object'
            AND data ? 'role'
            AND data - 'role' = '{}'::jsonb
            AND jsonb_typeof(data->'role') = 'string'
            AND data->>'role' IN ('owner', 'admin', 'operator', 'auditor')
        )
        OR (
            event_type = 'invitation.accepted'
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['invitationId', 'role']
            AND data - ARRAY['invitationId', 'role'] = '{}'::jsonb
            AND jsonb_typeof(data->'invitationId') = 'string'
            AND ((data->>'invitationId')::uuid)::text = data->>'invitationId'
            AND jsonb_typeof(data->'role') = 'string'
            AND data->>'role' IN ('owner', 'admin', 'operator', 'auditor')
        )
        OR (
            event_type = 'operation.schedule.materialized'
            AND jsonb_typeof(data) = 'object'
            AND data ? 'operationId'
            AND data - 'operationId' = '{}'::jsonb
            AND jsonb_typeof(data->'operationId') = 'string'
            AND ((data->>'operationId')::uuid)::text = data->>'operationId'
        )
        OR (
            event_type IN ('operation.schedule.failed', 'operation.schedule.expired')
            AND jsonb_typeof(data) = 'object'
            AND data ? 'reason'
            AND data - 'reason' = '{}'::jsonb
            AND jsonb_typeof(data->'reason') = 'string'
            AND (
                (event_type = 'operation.schedule.failed' AND data->>'reason' IN ('creator-authority-unavailable', 'materialization-conflict'))
                OR (event_type = 'operation.schedule.expired' AND data->>'reason' = 'window-expired')
            )
        )
        OR (
            event_type = 'operation.target.terminal'
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['operationId', 'targetState', 'terminalDisposition']
            AND data - ARRAY['operationId', 'targetState', 'terminalDisposition'] = '{}'::jsonb
            AND jsonb_typeof(data->'operationId') = 'string'
            AND ((data->>'operationId')::uuid)::text = data->>'operationId'
            AND jsonb_typeof(data->'targetState') = 'string'
            AND data->>'targetState' IN ('cancelled', 'expired', 'succeeded', 'failed', 'target-authority-revoked')
            AND jsonb_typeof(data->'terminalDisposition') = 'string'
            AND data->>'terminalDisposition' IN (
                'attempts-exhausted', 'authority-revoked', 'authority-revoked-postcondition-unavailable',
                'cancelled', 'expired', 'failed', 'lease-lost', 'policy-changed',
                'policy-unavailable', 'succeeded'
            )
        )
        OR (
            event_type = 'operation.target.dead-lettered'
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['operationId', 'deliveryAttemptId', 'terminalDisposition']
            AND data - ARRAY['operationId', 'deliveryAttemptId', 'terminalDisposition'] = '{}'::jsonb
            AND jsonb_typeof(data->'operationId') = 'string'
            AND ((data->>'operationId')::uuid)::text = data->>'operationId'
            AND jsonb_typeof(data->'deliveryAttemptId') = 'string'
            AND ((data->>'deliveryAttemptId')::uuid)::text = data->>'deliveryAttemptId'
            AND jsonb_typeof(data->'terminalDisposition') = 'string'
            AND data->>'terminalDisposition' = 'attempts-exhausted'
        )
        OR (
            event_type = 'mdm.profile-removal.requested'
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['payloadIdentifier', 'commandUuid']
            AND data - ARRAY['payloadIdentifier', 'commandUuid'] = '{}'::jsonb
            AND jsonb_typeof(data->'payloadIdentifier') = 'string'
            AND octet_length(data->>'payloadIdentifier') BETWEEN 1 AND 1024
            AND jsonb_typeof(data->'commandUuid') = 'string'
            AND ((data->>'commandUuid')::uuid)::text = data->>'commandUuid'
        )
        OR (
            event_type = 'mdm.enrolment.inactive'
            AND jsonb_typeof(data) = 'object'
            AND data ? 'inactivityStartedAt'
            AND data - 'inactivityStartedAt' = '{}'::jsonb
            AND jsonb_typeof(data->'inactivityStartedAt') = 'string'
            AND data->>'inactivityStartedAt' ~ 'Z$'
            AND (data->>'inactivityStartedAt')::timestamptz IS NOT NULL
            AND (data->>'inactivityStartedAt')::timestamptz <= occurred_at
        )
        OR (
            event_type = 'mdm.bootstrap-token.missing'
            AND jsonb_typeof(data) = 'object'
            AND data ? 'missingSince'
            AND data - 'missingSince' = '{}'::jsonb
            AND jsonb_typeof(data->'missingSince') = 'string'
            AND data->>'missingSince' ~ 'Z$'
            AND (data->>'missingSince')::timestamptz IS NOT NULL
            AND (data->>'missingSince')::timestamptz <= occurred_at
        )
        OR (
            event_type = 'mdm.push.routing-failure'
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['topic', 'tokenUpdateTally']
            AND data - ARRAY['topic', 'tokenUpdateTally'] = '{}'::jsonb
            AND jsonb_typeof(data->'topic') = 'string'
            AND data->>'topic' <> ''
            AND jsonb_typeof(data->'tokenUpdateTally') = 'number'
            AND (data->>'tokenUpdateTally')::bigint >= 1
        )
        OR (
            event_type IN ('mdm.push-certificate.expiring', 'mdm.push-certificate.rejected')
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['expiresAt', 'cause']
            AND data - ARRAY['expiresAt', 'cause'] = '{}'::jsonb
            AND jsonb_typeof(data->'expiresAt') = 'string'
            AND data->>'expiresAt' ~ 'Z$'
            AND (data->>'expiresAt')::timestamptz IS NOT NULL
            AND jsonb_typeof(data->'cause') = 'string'
            AND (
                (event_type = 'mdm.push-certificate.expiring' AND data->>'cause' = 'renewal-window')
                OR (event_type = 'mdm.push-certificate.rejected' AND data->>'cause' = 'provider-rejected')
            )
        )
            )
        )
        OR (
            event_type = 'mdm.declaration.saved'
            AND (
                jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'declarationId', 'revisionId', 'serverToken']
                AND data - ARRAY['schemaVersion', 'declarationId', 'revisionId', 'serverToken'] = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'declarationId') = 'string'
                AND ((data->>'declarationId')::uuid)::text = data->>'declarationId'
                AND (data->>'declarationId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data->'revisionId') = 'string'
                AND ((data->>'revisionId')::uuid)::text = data->>'revisionId'
                AND (data->>'revisionId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data->'serverToken') = 'string'
                AND data->>'serverToken' ~ '^[0-9a-f]{64}$'
            ) IS TRUE
        )
        OR (
            event_type IN ('mdm.declaration.assigned', 'mdm.declaration.unassigned')
            AND (
                jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'declarationId']
                AND data - ARRAY['schemaVersion', 'declarationId'] = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'declarationId') = 'string'
                AND ((data->>'declarationId')::uuid)::text = data->>'declarationId'
                AND (data->>'declarationId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            ) IS TRUE
        )
        OR (
            event_type = 'mdm.declarative.enablement-requested'
            AND (
                jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'commandUuid', 'declarationsToken', 'newlyEnabled', 'irreversible']
                AND data - ARRAY['schemaVersion', 'commandUuid', 'declarationsToken', 'newlyEnabled', 'irreversible'] = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'commandUuid') = 'string'
                AND ((data->>'commandUuid')::uuid)::text = data->>'commandUuid'
                AND (data->>'commandUuid')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data->'declarationsToken') = 'string'
                AND data->>'declarationsToken' ~ '^[0-9a-f]{64}$'
                AND jsonb_typeof(data->'newlyEnabled') = 'boolean'
                AND data->'irreversible' = 'true'::jsonb
            ) IS TRUE
        )
        OR (
            event_type = 'device.enrollment.preauthorization.minted'
            AND (
                jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'batchId']
                AND data - ARRAY['schemaVersion', 'batchId'] = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'batchId') = 'string'
                AND ((data->>'batchId')::uuid)::text = data->>'batchId'
                AND (data->>'batchId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            ) IS TRUE
        )
        OR (
            event_type = 'device.enrollment.preauthorization.listed'
            AND (
                jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'resultCount']
                AND data - ARRAY['schemaVersion', 'resultCount'] = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'resultCount') = 'number'
                AND (data->>'resultCount')::numeric = trunc((data->>'resultCount')::numeric)
                AND (data->>'resultCount')::numeric BETWEEN 0 AND 500
            ) IS TRUE
        )
        OR (
            event_type = 'device.enrollment.preauthorization.revoked'
            AND (
                jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'priorState']
                AND data - ARRAY['schemaVersion', 'priorState'] = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'priorState') = 'string'
                AND data->>'priorState' IN ('active', 'reserved')
            ) IS TRUE
        )
        OR (
            event_type = 'device.enrollment.preauthorization.mint-refused'
            AND (
                jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'reason']
                AND data - ARRAY['schemaVersion', 'reason'] = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'reason') = 'string'
                AND data->>'reason' IN ('authority-refused', 'target-group-not-found', 'target-group-unavailable', 'expiry-refused')
            ) IS TRUE
        )
        OR (
            event_type = 'device.enrollment.preauthorization.list-refused'
            AND (
                jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'reason']
                AND data - ARRAY['schemaVersion', 'reason'] = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND data->'reason' = '"authority-refused"'::jsonb
            ) IS TRUE
        )
        OR (
            event_type = 'device.enrollment.preauthorization.revoke-refused'
            AND (
                jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'reason']
                AND data - ARRAY['schemaVersion', 'reason'] = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'reason') = 'string'
                AND data->>'reason' IN ('authority-refused', 'authorization-not-found', 'terminal-state')
            ) IS TRUE
        )
    );

ALTER TABLE audit_events
    DROP CONSTRAINT audit_events_actor_subject_check;

ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_actor_subject_check CHECK (
        (event_type = 'foundation.started' AND actor_user_id IS NULL AND subject_id IS NULL)
        OR (event_type = 'user.bootstrapped' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'user.authenticated' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL AND actor_user_id = subject_id)
        OR (event_type = 'credential.disabled' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'recovery.session.created' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('recovery.address.registered', 'recovery.address.changed') AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL AND actor_user_id = subject_id)
        OR (event_type IN ('recovery.token.issued', 'recovery.token.consumed', 'recovery.token.failed') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'recovery.request.unknown' AND actor_user_id IS NULL AND subject_id IS NULL)
        OR (event_type = 'development.authentication.used' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('device.enrollment.approved', 'device.enrollment.rejected') AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('device.enrollment.completed', 'device.authentication.anomaly', 'device.key.rotated', 'device.stopped-reporting') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'device.authority.revoked' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'device.retirement.completed' AND actor_user_id IS NOT NULL AND subject_id IS NULL)
        OR (event_type = 'device.update-ring.assigned' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'diagnostics.levels.changed' AND actor_user_id IS NOT NULL)
        OR (event_type IN ('homebrew-inventory-observation-accepted', 'homebrew.containment-violation', 'homebrew.containment-recorded') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'policy.activated' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'retention.maintenance.completed' AND actor_user_id IS NULL AND subject_id IS NULL)
        OR (event_type = 'retention.policy.changed' AND actor_user_id IS NOT NULL AND subject_id IS NULL)
        OR (event_type = 'invitation.created' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'invitation.accepted' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'operation.created' AND subject_id IS NOT NULL AND ((actor_user_id IS NOT NULL AND actor_device_id IS NULL) OR (actor_user_id IS NULL AND actor_device_id IS NOT NULL)))
        OR (event_type = 'operation.cancelled' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('operation.schedule.created', 'operation.schedule.cancelled') AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('operation.schedule.materialized', 'operation.schedule.failed', 'operation.schedule.expired', 'operation.target.terminal', 'operation.target.dead-lettered') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'export.materialized' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'homebrew.mirror-assignment.published' AND actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('user.role.changed', 'user.disabled', 'user.reinstated', 'user.removed', 'export.downloaded', 'sensitive.value.read') AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'onboarding.dismissed' AND actor_user_id IS NOT NULL AND subject_id = actor_user_id)
        OR (event_type IN ('mdm.push.token-dead', 'mdm.enrolment.inactive', 'mdm.push.routing-failure') AND actor_user_id IS NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('mdm.push-certificate.expiring', 'mdm.push-certificate.rejected') AND actor_user_id IS NULL AND actor_device_id IS NULL AND subject_id IS NULL)
        OR (event_type = 'mdm.profile-removal.requested' AND actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'mdm.bootstrap-token.missing' AND actor_user_id IS NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('mdm.declaration.saved', 'mdm.declaration.assigned', 'mdm.declaration.unassigned', 'mdm.declarative.enablement-requested')
            AND actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('device.enrollment.preauthorization.minted', 'device.enrollment.preauthorization.revoked', 'device.enrollment.preauthorization.revoke-refused')
            AND actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('device.enrollment.preauthorization.listed', 'device.enrollment.preauthorization.mint-refused', 'device.enrollment.preauthorization.list-refused')
            AND actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NULL)
    );
