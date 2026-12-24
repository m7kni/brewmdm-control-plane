-- brewmdm-migration: 024
-- from-digest: c8dac8cc4c67e96829d25c4cc73f7745764f4561e4fb7bba24d57e6cce398b74
-- to-digest: af76cc7779a8d6f4aa4905a7c483ee397810be69c326685476a1b74eb8493c75
-- Mint verifies and locks the active Owner session in the same transaction.
-- Keep its immutable UUID provenance after transient browser-session retention.
ALTER TABLE preauthorized_enrollment_authorizations
    DROP CONSTRAINT preauthorized_enrollment_authorizatio_minted_by_session_id_fkey;
