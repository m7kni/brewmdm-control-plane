-- Admit the already-wired external device metadata scheduler domain without
-- replacing either scheduler table. Dropping and re-adding only the closed
-- CHECK constraints preserves every cursor and run row in place.
ALTER TABLE maintenance_domain_cursors
    DROP CONSTRAINT maintenance_domain_cursors_domain_check,
    ADD CONSTRAINT maintenance_domain_cursors_domain_check CHECK (domain IN (
        'retention',
        'transient',
        'invitation',
        'quota',
        'external_device_metadata'
    ));

ALTER TABLE maintenance_domain_runs
    DROP CONSTRAINT maintenance_domain_runs_domain_check,
    ADD CONSTRAINT maintenance_domain_runs_domain_check CHECK (domain IN (
        'retention',
        'transient',
        'invitation',
        'quota',
        'external_device_metadata'
    ));
