-- brewmdm-migration: 193
-- from-digest: 7db9f5dfa9160ef88449b95ce98a8978d2468b325482e8a3a67d2e5816783df0
-- to-digest: 422dbb8d13cf6cb2d214c26d67dba992e93acb230e9bebc2e8866b0f46f03468

-- Keep the existing channel-bound reveal path. No historical challenge
-- selected an escrow record, and this step does not authorise one to do so.
ALTER TABLE public.mdm_activation_lock_reveal_challenges
    ADD COLUMN escrow_id uuid,
    ADD CONSTRAINT mdm_activation_lock_reveal_challenges_legacy_selector_check
        CHECK (escrow_id IS NULL);
