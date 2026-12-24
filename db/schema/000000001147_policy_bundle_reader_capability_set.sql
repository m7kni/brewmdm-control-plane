-- NULL keeps legacy evidence unbound; it does not represent the empty set.
ALTER TABLE policy_effective_bundles
    ADD COLUMN reader_capability_set_digest bytea
    CONSTRAINT policy_effective_bundles_reader_capability_set_digest_length
    CHECK (octet_length(reader_capability_set_digest) = 32);
