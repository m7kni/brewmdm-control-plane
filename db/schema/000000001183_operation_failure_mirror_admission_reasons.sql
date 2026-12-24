-- Mirror admission failure reasons (protocol batch 2026-11-29, macos-agent #284).
-- An endpoint holding a selected Homebrew mirror assignment admits a remote
-- formula install or upgrade before it asks to start. A refused or unreachable
-- admission ends the operation at prelaunch with one of two named reasons, so
-- the prelaunch reason set gains mirror-admission-refused and
-- mirror-admission-unavailable. The post-start set is unchanged: admission
-- always precedes start. The original check spans stage and failure_reason, so
-- PostgreSQL named it operation_failure_receipts_check.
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
