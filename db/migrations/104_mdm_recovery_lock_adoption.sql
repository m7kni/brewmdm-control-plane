-- brewmdm-migration: 104
-- from-digest: 72a5c562d2acffff45e737f034ec7f4cf223046db51da9d843cae46751f5736b
-- to-digest: ab6da814e25812b313f43c2c75c92d1a631925971ef50f7085429592c9d7696d

-- Recovery Lock retirement and adoption (BMC-0443), on fragment 1083.
--
-- An acknowledged clear no longer supersedes the password it removed at once.
-- That version becomes retiring: it stays revealable until a SecurityInfo
-- answer from the device's current Authenticate generation, received after the
-- clear, reports IsRecoveryLockEnabled=false, and is superseded from then on.
-- A verified new password also supersedes it.
--
-- An adoption re-binds a password stored under an earlier Authenticate
-- generation or enrolment (a Mac that re-enrolled without erase and kept its
-- lock) to the current one. It is a new version holding the same password,
-- sealed again under its own identity, naming the stale version it copies in
-- current_from_id. It is verified by the one VerifyRecoveryLock it queues, so
-- command_id and verify_command_id are that command. It becomes current only
-- on PasswordVerified=true; it changes nothing on the device, so any other
-- answer fails it and it is never pending or uncertain.
ALTER TABLE mdm_recovery_lock_custody DROP CONSTRAINT mdm_recovery_lock_custody_operation_check;
ALTER TABLE mdm_recovery_lock_custody ADD CONSTRAINT mdm_recovery_lock_custody_operation_check
    CHECK (operation IN ('set', 'rotate', 'clear', 'adopt'));
ALTER TABLE mdm_recovery_lock_custody DROP CONSTRAINT mdm_recovery_lock_custody_state_check;
ALTER TABLE mdm_recovery_lock_custody ADD CONSTRAINT mdm_recovery_lock_custody_state_check
    CHECK (state IN ('pending', 'verifying', 'current', 'superseded', 'failed', 'uncertain', 'cleared', 'retiring'));
-- A retiring version was verified: it is never a clear and has a verifier.
ALTER TABLE mdm_recovery_lock_custody DROP CONSTRAINT mdm_recovery_lock_custody_check5;
ALTER TABLE mdm_recovery_lock_custody ADD CONSTRAINT mdm_recovery_lock_custody_clear_state_check
    CHECK (state NOT IN ('verifying', 'current', 'superseded', 'retiring') OR operation <> 'clear');
ALTER TABLE mdm_recovery_lock_custody DROP CONSTRAINT mdm_recovery_lock_custody_check6;
ALTER TABLE mdm_recovery_lock_custody ADD CONSTRAINT mdm_recovery_lock_custody_verified_state_check
    CHECK (state NOT IN ('verifying', 'current', 'superseded', 'retiring') OR verify_command_id IS NOT NULL);
ALTER TABLE mdm_recovery_lock_custody ADD CONSTRAINT mdm_recovery_lock_custody_adopt_check
    CHECK (operation <> 'adopt' OR (verify_command_id IS NOT NULL AND verify_command_id = command_id AND current_from_id IS NOT NULL AND state IN ('verifying', 'current', 'superseded', 'retiring', 'failed')));

-- The closed Recovery Lock audit facts admit the adopt operation, the
-- superseded outcome of a cleared password the device confirmed off, and a
-- reveal of a retiring version. Still no password, digest or fragment of one.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_recovery_lock_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_recovery_lock_check CHECK (
    event_type NOT IN ('mdm.recovery-lock.change-requested', 'mdm.recovery-lock.change-resolved', 'mdm.recovery-lock.password-revealed') OR ((
        actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND (event_type = 'mdm.recovery-lock.change-resolved') = (actor_user_id IS NULL)
        AND (actor_user_id IS NULL OR actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid)
        AND jsonb_typeof(data) = 'object'
        AND (data -> 'schemaVersion') = '1'::jsonb
        AND jsonb_typeof(data -> 'credentialId') = 'string'
        AND (data ->> 'credentialId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND CASE event_type
            WHEN 'mdm.recovery-lock.change-requested' THEN
                (data ?& ARRAY['schemaVersion', 'credentialId', 'operation', 'commandUuid'])
                AND ((data - ARRAY['schemaVersion', 'credentialId', 'operation', 'commandUuid']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'operation') = 'string' AND (data ->> 'operation') IN ('set', 'rotate', 'clear', 'verify', 'adopt')
                AND jsonb_typeof(data -> 'commandUuid') = 'string'
                AND (data ->> 'commandUuid') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            WHEN 'mdm.recovery-lock.change-resolved' THEN
                (data ?& ARRAY['schemaVersion', 'credentialId', 'operation', 'outcome'])
                AND ((data - ARRAY['schemaVersion', 'credentialId', 'operation', 'outcome']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'operation') = 'string' AND (data ->> 'operation') IN ('set', 'rotate', 'clear', 'adopt')
                AND jsonb_typeof(data -> 'outcome') = 'string' AND (data ->> 'outcome') IN ('current', 'cleared', 'failed', 'uncertain', 'superseded')
            WHEN 'mdm.recovery-lock.password-revealed' THEN
                (data ?& ARRAY['schemaVersion', 'credentialId', 'credentialState', 'generationCurrent', 'reasonCode', 'stepUp'])
                AND ((data - ARRAY['schemaVersion', 'credentialId', 'credentialState', 'generationCurrent', 'reasonCode', 'stepUp']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'credentialState') = 'string' AND (data ->> 'credentialState') IN ('pending', 'verifying', 'current', 'uncertain', 'retiring')
                AND jsonb_typeof(data -> 'generationCurrent') = 'boolean'
                AND jsonb_typeof(data -> 'reasonCode') = 'string' AND (data ->> 'reasonCode') IN ('user_locked_out', 'device_recovery', 'security_investigation', 'other')
                AND jsonb_typeof(data -> 'stepUp') = 'string' AND (data ->> 'stepUp') = 'fresh-native-owner'
            ELSE false
        END
    ) IS TRUE)
) NOT VALID;
