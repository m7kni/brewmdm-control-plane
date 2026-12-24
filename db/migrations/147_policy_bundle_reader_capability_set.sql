-- brewmdm-migration: 147
-- from-digest: debf3f786674283eb6a519269e3b5082aa6c923eddee17a3ccaffa792ed43662
-- to-digest: 8df51b0919f4a22e1452e580219584054bc8859f6fe4edb3e253c308fcf2e780

-- NULL keeps legacy evidence unbound; it does not represent the empty set.
ALTER TABLE policy_effective_bundles
    ADD COLUMN reader_capability_set_digest bytea
    CONSTRAINT policy_effective_bundles_reader_capability_set_digest_length
    CHECK (octet_length(reader_capability_set_digest) = 32);
