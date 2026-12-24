-- brewmdm-migration: 165
-- from-digest: 6791e449087c1f003e1e5873b5bdf750ed5209f16e6032f0d702269fcec6f9e9
-- to-digest: 681ee2884d17355c84a86ce2540ff870ca66e8685d4a372cf82e8a656835d59c

-- Mirror admission failure reasons (protocol batch 2026-11-29, macos-agent #284).
-- The prelaunch failure reasons gain mirror-admission-refused and
-- mirror-admission-unavailable; the post-start set is unchanged. Existing rows
-- all satisfy the wider check.
ALTER TABLE operation_failure_receipts
    DROP CONSTRAINT operation_failure_receipts_check;

ALTER TABLE operation_failure_receipts
    ADD CONSTRAINT operation_failure_receipts_failure_reason_check CHECK (
        (stage = 'prelaunch' AND failure_reason IN (
            'target-authority-changed', 'policy-refresh-unavailable',
            'policy-changed', 'authoritative-state-unavailable',
            'mirror-admission-refused', 'mirror-admission-unavailable'
        ))
        OR
        (stage = 'post-start' AND failure_reason IN (
            'target-authority-changed', 'policy-changed',
            'authoritative-state-unavailable',
            'report-construction-or-reservation-unavailable'
        ))
    );
