CREATE TABLE audit_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type text NOT NULL CHECK (event_type IN ('foundation.started', 'user.bootstrapped', 'user.authenticated', 'credential.disabled', 'recovery.session.created', 'recovery.address.registered', 'recovery.address.changed', 'recovery.token.issued', 'recovery.token.consumed', 'recovery.token.failed', 'recovery.request.unknown', 'development.authentication.used', 'device.enrollment.approved', 'device.enrollment.rejected', 'device.enrollment.completed', 'device.authentication.anomaly', 'device.key.rotated', 'device.authority.revoked', 'device.retirement.completed', 'device.update-ring.assigned', 'diagnostics.levels.changed', 'homebrew-inventory-observation-accepted', 'homebrew.containment-recorded', 'homebrew.containment-violation', 'policy.activated', 'retention.maintenance.completed', 'retention.policy.changed', 'invitation.created', 'invitation.accepted', 'operation.created', 'operation.cancelled', 'operation.schedule.created', 'operation.schedule.cancelled', 'operation.schedule.materialized', 'operation.schedule.failed', 'operation.schedule.expired', 'operation.target.terminal', 'operation.target.dead-lettered', 'export.materialized', 'export.downloaded')),
    actor_user_id uuid,
    actor_device_id uuid,
    subject_id uuid,
    occurred_at timestamptz NOT NULL,
    CHECK (actor_user_id IS NULL OR actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CHECK (actor_device_id IS NULL OR actor_device_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CHECK (subject_id IS NULL OR subject_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    data jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (
        (data = '{}'::jsonb AND event_type NOT IN ('development.authentication.used', 'device.authentication.anomaly', 'device.retirement.completed', 'device.update-ring.assigned', 'diagnostics.levels.changed', 'homebrew-inventory-observation-accepted', 'homebrew.containment-recorded', 'homebrew.containment-violation', 'retention.maintenance.completed', 'retention.policy.changed', 'invitation.created', 'invitation.accepted', 'operation.schedule.materialized', 'operation.schedule.failed', 'operation.schedule.expired', 'operation.target.terminal', 'operation.target.dead-lettered'))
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
    ),
    CHECK (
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
        OR (event_type = 'device.enrollment.completed' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'device.authentication.anomaly' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'device.key.rotated' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'device.authority.revoked' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'device.retirement.completed' AND actor_user_id IS NOT NULL AND subject_id IS NULL)
        OR (event_type = 'device.update-ring.assigned' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'diagnostics.levels.changed' AND actor_user_id IS NOT NULL)
        OR (event_type = 'homebrew-inventory-observation-accepted' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'homebrew.containment-violation' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'homebrew.containment-recorded' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'policy.activated' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'retention.maintenance.completed' AND actor_user_id IS NULL AND subject_id IS NULL)
        OR (event_type = 'retention.policy.changed' AND actor_user_id IS NOT NULL AND subject_id IS NULL)
        OR (event_type = 'invitation.created' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'invitation.accepted' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'operation.created' AND subject_id IS NOT NULL AND (
            (actor_user_id IS NOT NULL AND actor_device_id IS NULL)
            OR (actor_user_id IS NULL AND actor_device_id IS NOT NULL)
        ))
        OR (event_type = 'operation.cancelled' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('operation.schedule.created', 'operation.schedule.cancelled') AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('operation.schedule.materialized', 'operation.schedule.failed', 'operation.schedule.expired') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('operation.target.terminal', 'operation.target.dead-lettered') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
		OR (event_type IN ('export.materialized', 'export.downloaded') AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
    ),
    CHECK (actor_device_id IS NULL OR event_type = 'operation.created')
);

CREATE INDEX audit_events_occurred_at_idx ON audit_events (occurred_at, id);

CREATE TABLE outbox_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    topic text NOT NULL CHECK (topic IN ('audit.event-recorded', 'report.digest-ready')),
    payload jsonb NOT NULL CHECK (
        jsonb_typeof(payload) = 'object'
        AND CASE topic
            WHEN 'audit.event-recorded' THEN (
                payload ? 'auditEventId'
                AND jsonb_typeof(payload -> 'auditEventId') = 'string'
                AND payload - 'auditEventId' = '{}'::jsonb
                AND ((payload ->> 'auditEventId')::uuid)::text = payload ->> 'auditEventId'
                AND (payload ->> 'auditEventId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            )
            WHEN 'report.digest-ready' THEN (
                payload ? 'reportDigestId'
                AND jsonb_typeof(payload -> 'reportDigestId') = 'string'
                AND payload - 'reportDigestId' = '{}'::jsonb
                AND ((payload ->> 'reportDigestId')::uuid)::text = payload ->> 'reportDigestId'
                AND (payload ->> 'reportDigestId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            )
            ELSE false
        END
    ),
    created_at timestamptz NOT NULL,
    available_at timestamptz NOT NULL,
    lease_until timestamptz,
    lease_generation bigint NOT NULL DEFAULT 0 CHECK (lease_generation >= 0),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    delivered_at timestamptz,
    dead_lettered_at timestamptz,
    CHECK (delivered_at IS NULL OR dead_lettered_at IS NULL)
);

CREATE INDEX outbox_events_available_idx
    ON outbox_events (available_at, id)
    WHERE delivered_at IS NULL AND dead_lettered_at IS NULL;

CREATE TABLE outbox_delivery_receipts (
    delivery_id uuid PRIMARY KEY REFERENCES outbox_events(id) ON DELETE CASCADE,
    topic text NOT NULL CHECK (topic = 'audit.event-recorded'),
    audit_event_id uuid NOT NULL REFERENCES audit_events(id) ON DELETE CASCADE,
    notified_at timestamptz NOT NULL
);

REVOKE ALL ON audit_events, outbox_events, outbox_delivery_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON audit_events TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON outbox_events TO brewmdm_app;
GRANT SELECT, INSERT ON outbox_delivery_receipts TO brewmdm_app;
