-- #4668: an Owner or Admin applies a reviewed plan in the console. A receipt and
-- its audit events now name exactly one actor: a token, or a person and their
-- session. minted_by_user_id stays the person in both cases. session_id has no
-- foreign key, so the receipt never holds an expired session open.
ALTER TABLE fleet_config_apply_receipts
    ALTER COLUMN token_id DROP NOT NULL,
    ALTER COLUMN token_scope DROP NOT NULL,
    ADD COLUMN session_id uuid CHECK (session_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    DROP CONSTRAINT fleet_config_apply_receipts_token_scope_check,
    ADD CONSTRAINT fleet_config_apply_receipts_token_scope_check CHECK (token_scope IN ('fleet-config:apply', 'agent:operations')),
    ADD CONSTRAINT fleet_config_apply_receipts_actor_check CHECK (
        (token_id IS NOT NULL) = (token_scope IS NOT NULL) AND num_nonnulls(token_id, session_id) = 1
    );

-- The console applies only the plan of the server's latest comparison, so that
-- comparison keeps the digest of the bytes it planned. A row from before this
-- step has none until the next comparison.
ALTER TABLE fleet_config_git_refresh
    ADD COLUMN bundle_digest bytea CHECK (octet_length(bundle_digest) = 32);
