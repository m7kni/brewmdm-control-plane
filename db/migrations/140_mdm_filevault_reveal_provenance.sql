-- brewmdm-migration: 140
-- from-digest: 4a3653ee7bbb374fe7f8a5db539357fbd354445e7f1dc5b2d12c20564c4893ea
-- to-digest: 545116b55a6b2258352337cc266910142fe255f8d70b58fc65cd3e627a3a1967
-- FileVault personal recovery key reveal (#341): custody provenance stamps and
-- actor-bound reveal ceremonies. docs/design/filevault-recovery-key-reveal.md
-- is the contract.
--
-- Every existing escrow row starts unattested: no backfill can prove which
-- authentication generation produced it. Only the verified Connect path writes
-- these stamps (internal/mdm/filevault/ingest.go).
ALTER TABLE mdm_filevault_prk_escrow
    ADD COLUMN source_authentication_generation uuid,
    ADD COLUMN rotation_confirmation_authentication_generation uuid,
    ADD COLUMN confirmed_authentication_generation uuid,
    ADD CONSTRAINT mdm_filevault_prk_escrow_source_generation_check CHECK (
        source_authentication_generation IS NULL
        OR source_authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid),
    ADD CONSTRAINT mdm_filevault_prk_escrow_rotation_generation_check CHECK (
        rotation_confirmation_authentication_generation IS NULL
        OR rotation_confirmation_authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid),
    ADD CONSTRAINT mdm_filevault_prk_escrow_confirmed_generation_check CHECK (
        confirmed_authentication_generation IS NULL
        OR confirmed_authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid),
    ADD CONSTRAINT mdm_filevault_prk_escrow_confirmed_generation_provenance_check CHECK (
        confirmed_authentication_generation IS NULL
        OR (last_confirmed_at IS NOT NULL AND last_confirmed_command_id IS NOT NULL
            AND last_confirmed_enrolment_id IS NOT NULL)),
    ADD CONSTRAINT mdm_filevault_prk_escrow_rotation_generation_provenance_check CHECK (
        rotation_confirmation_authentication_generation IS NULL
        OR (source = 'rotate_result' AND source_authentication_generation IS NOT NULL
            AND rotation_confirmation_authentication_generation = source_authentication_generation
            AND state <> 'rotation_candidate'));
-- The source stamp gets no UPDATE grant: it is immutable to the application.
-- Only completeRotation writes the rotation stamp and only recordConfirmation
-- writes the confirmation stamp (TestFileVaultConfirmationStampWritersAndCallSites).
GRANT UPDATE (rotation_confirmation_authentication_generation) ON mdm_filevault_prk_escrow TO brewmdm_app;
GRANT UPDATE (confirmed_authentication_generation) ON mdm_filevault_prk_escrow TO brewmdm_app;

-- Version 1 bindings cannot prove the actor-bound contract. Their parent
-- mdm_secret_reveal challenges stay: an orphaned parent cannot reveal without a
-- binding and expires normally, and sibling purposes share the challenge kind.
DELETE FROM mdm_filevault_reveal_challenge_bindings;
-- One live FileVault ceremony per actor across every session and tab. Session
-- and channel become plain values: an unknown channel can be bound (begin
-- parity) and collecting a session does not free the actor's slot. Neither is
-- authority; finish re-proves both under lock.
ALTER TABLE mdm_filevault_reveal_challenge_bindings
    ADD COLUMN actor_user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    ADD CONSTRAINT mdm_filevault_reveal_challenge_bindings_actor_key UNIQUE (actor_user_id),
    DROP CONSTRAINT mdm_filevault_reveal_challenge_bindings_session_id_fkey,
    DROP CONSTRAINT mdm_filevault_reveal_challenge_bindings_device_channel_id_fkey,
    ADD CONSTRAINT mdm_filevault_reveal_challenge_bindings_current_only_check CHECK (include_previous = false);
