-- An intent receipt keeps its actor session UUID after transient session
-- retention. The receipt and its actor provenance outlive the browser session.
ALTER TABLE mdm_profile_intent_receipts
    DROP CONSTRAINT mdm_profile_intent_receipts_actor_session_id_fkey;
