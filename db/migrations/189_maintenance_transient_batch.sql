-- brewmdm-migration: 189
-- from-digest: 3f7a599c8a3775fab820edb3ec4ac045965882440ee8b40df7e6f53558098ed9
-- to-digest: 16f8baca3dbc70dbc8f933097f5d3b9c7d094a4246737fef1a514456fc1d623b

-- Keep a transient run's first batch so retries can verify its stored receipt.
-- Leave older runs unbound; a pending receipt can prove its original batch.
ALTER TABLE maintenance_domain_runs
    ADD COLUMN transient_batch_size bigint,
    ADD CONSTRAINT maintenance_domain_runs_transient_batch_size_check CHECK (
        transient_batch_size IS NULL OR (domain = 'transient' AND transient_batch_size > 0)
    );
