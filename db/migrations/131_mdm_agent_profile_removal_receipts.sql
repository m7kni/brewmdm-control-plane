-- brewmdm-migration: 131
-- from-digest: 13b05954586570b2a737fe473c579177fab3b48676527461832b0748cf4e1e16
-- to-digest: 14a198f67f14eb8028d7f11ca1e8c49ad500813d42590b0bb8b54d1d5cd48c71

-- An agent credential may record a removal receipt for a directly assigned
-- profile. Only the agent branch changes: an agent row may now be absent, and
-- an absent row names no desired profile. The other two branches are unchanged.
ALTER TABLE mdm_profile_intent_receipts
    DROP CONSTRAINT mdm_profile_intent_receipts_layer_actor_check;
ALTER TABLE mdm_profile_intent_receipts
    ADD CONSTRAINT mdm_profile_intent_receipts_layer_actor_check CHECK (
        (authority = 'layer_composition' AND actor_user_id IS NULL AND actor_session_id IS NULL
            AND layer_evaluation_id IS NOT NULL AND agent_use_id IS NULL)
        OR (authority <> 'layer_composition' AND actor_user_id IS NOT NULL AND actor_session_id IS NOT NULL
            AND layer_evaluation_id IS NULL AND agent_use_id IS NULL)
        OR (authority = 'operations.create' AND actor_user_id IS NOT NULL AND actor_session_id IS NULL
            AND layer_evaluation_id IS NULL AND agent_use_id IS NOT NULL
            AND (desired_present OR desired_profile_id IS NULL))
    );
