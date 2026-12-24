-- brewmdm-migration: 025
-- from-digest: af76cc7779a8d6f4aa4905a7c483ee397810be69c326685476a1b74eb8493c75
-- to-digest: 7603025db709afc5034616c41c30a713f0f4e5bb449e7d88b78df328cfd09abb
-- Keep profile intent actor provenance after transient browser session expiry.
ALTER TABLE mdm_profile_intent_receipts
    DROP CONSTRAINT mdm_profile_intent_receipts_actor_session_id_fkey;
