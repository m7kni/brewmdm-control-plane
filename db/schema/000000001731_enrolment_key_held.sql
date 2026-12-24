-- m7kni/brewmdm-linux-agent#61: a completion finds an active endpoint by its key,
-- and the audit log names that endpoint when a copied key is refused. The check is
-- the current one with one more class. NOT VALID, as before.
CREATE INDEX device_keys_fingerprint_idx ON public.device_keys (key_fingerprint);

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_device_lifecycle_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_device_lifecycle_check CHECK (
    CASE
        WHEN event_type NOT IN ('device.authentication.anomaly', 'device.authority.revoked', 'device.enrollment.approved',
                'device.enrollment.completed', 'device.enrollment.rejected', 'device.key.rotated',
                'device.retirement.completed', 'device.stopped-reporting', 'device.update-ring.assigned') THEN true
        ELSE (CASE
            WHEN event_type = 'device.authentication.anomaly' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'anomalyClass', 'ceremony', 'expected', 'observed', 'disposition',
                    'deviceId', 'keyId', 'challengeId', 'operationId']
                AND (data - ARRAY['schemaVersion', 'anomalyClass', 'ceremony', 'expected', 'observed', 'disposition',
                    'deviceId', 'keyId', 'challengeId', 'operationId']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'deviceId') = 'string'
                AND (((data->>'deviceId')::uuid)::text) = (data->>'deviceId')
                AND ((data->>'deviceId')::uuid) = subject_id
                AND jsonb_typeof(data->'keyId') = 'string'
                AND (((data->>'keyId')::uuid)::text) = (data->>'keyId')
                AND ((data->>'anomalyClass' = 'session-challenge-unbound'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-bound-to-device-key'
                        AND data->>'observed' = 'challenge-not-bound-to-device-key')
                    OR (data->>'anomalyClass' = 'session-challenge-terminal'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-pending'
                        AND data->>'observed' = 'challenge-terminal')
                    OR (data->>'anomalyClass' = 'session-challenge-expired'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-unexpired'
                        AND data->>'observed' = 'challenge-expired')
                    OR (data->>'anomalyClass' = 'session-challenge-state-invalid'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-state-valid'
                        AND data->>'observed' = 'challenge-state-invalid')
                    OR (data->>'anomalyClass' = 'session-proof-verification-failed'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'proof-valid'
                        AND data->>'observed' = 'proof-invalid')
                    OR (data->>'anomalyClass' = 'rotation-current-proof-verification-failed'
                        AND data->>'ceremony' = 'device-key-rotation'
                        AND data->>'expected' = 'current-key-proof-valid'
                        AND data->>'observed' = 'current-key-proof-invalid')
                    OR (data->>'anomalyClass' = 'rotation-proposed-proof-verification-failed'
                        AND data->>'ceremony' = 'device-key-rotation'
                        AND data->>'expected' = 'proposed-key-proof-valid'
                        AND data->>'observed' = 'proposed-key-proof-invalid')
                    OR (data->>'anomalyClass' = 'rotation-proofs-verification-failed'
                        AND data->>'ceremony' = 'device-key-rotation'
                        AND data->>'expected' = 'current-and-proposed-key-proofs-valid'
                        AND data->>'observed' = 'current-and-proposed-key-proofs-invalid')
                    OR (data->>'anomalyClass' = 'enrolment-key-held-by-active-endpoint'
                        AND data->>'ceremony' = 'device-enrolment'
                        AND data->>'expected' = 'key-not-held-by-active-endpoint'
                        AND data->>'observed' = 'key-held-by-active-endpoint'
                        AND data->>'disposition' = 'refused'))
                AND data->>'disposition' IN ('refused', 'tolerated')
                AND (data->>'disposition' <> 'tolerated'
                    OR data->>'anomalyClass' = 'session-challenge-expired')
                AND ((data->>'ceremony' IN ('device-session', 'device-enrolment')
                        AND jsonb_typeof(data->'challengeId') = 'string'
                        AND (((data->>'challengeId')::uuid)::text) = (data->>'challengeId')
                        AND data->'operationId' = 'null'::jsonb)
                    OR (data->>'ceremony' = 'device-key-rotation'
                        AND jsonb_typeof(data->'operationId') = 'string'
                        AND (((data->>'operationId')::uuid)::text) = (data->>'operationId')
                        AND data->'challengeId' = 'null'::jsonb))
            WHEN event_type IN ('device.authority.revoked', 'device.enrollment.approved', 'device.enrollment.rejected') THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type IN ('device.enrollment.completed', 'device.key.rotated', 'device.stopped-reporting') THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'device.retirement.completed' THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'retiredCount'
                AND (data - 'retiredCount') = '{}'::jsonb
                AND jsonb_typeof(data->'retiredCount') = 'number'
                AND ((data->>'retiredCount')::bigint) > 0
            WHEN event_type = 'device.update-ring.assigned' THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'ring'
                AND (data - 'ring') = '{}'::jsonb
                AND jsonb_typeof(data->'ring') = 'string'
                AND data->>'ring' IN ('canary', 'early', 'broad')
        END) IS TRUE
    END
) NOT VALID;
