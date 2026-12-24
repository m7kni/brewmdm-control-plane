-- Keep the existing channel-bound reveal path. No historical challenge
-- selected an escrow record, and this step does not authorise one to do so.
ALTER TABLE public.mdm_activation_lock_reveal_challenges
    ADD COLUMN escrow_id uuid,
    ADD CONSTRAINT mdm_activation_lock_reveal_challenges_legacy_selector_check
        CHECK (escrow_id IS NULL);
