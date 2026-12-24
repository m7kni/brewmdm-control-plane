-- Keep a transient run's first batch so retries can verify its stored receipt.
-- Leave older runs unbound; a pending receipt can prove its original batch.
ALTER TABLE maintenance_domain_runs
    ADD COLUMN transient_batch_size bigint,
    ADD CONSTRAINT maintenance_domain_runs_transient_batch_size_check CHECK (
        transient_batch_size IS NULL OR (domain = 'transient' AND transient_batch_size > 0)
    );
