-- A history row records the first server delivery of the selected signed
-- bundle. It deliberately does not claim endpoint application without an
-- endpoint acknowledgement contract.
ALTER TABLE brewfile_execution_history
    DROP CONSTRAINT brewfile_execution_history_event_check,
    ADD COLUMN effective_revision bigint CHECK (effective_revision > 0),
    ADD COLUMN selector_kind text CHECK (selector_kind IN ('fleet', 'group', 'device')),
    ADD COLUMN selector_group_id uuid REFERENCES device_groups (id),
    ADD CONSTRAINT brewfile_execution_history_event_check CHECK (event IN ('policy-delivered')),
    ADD CONSTRAINT brewfile_execution_history_selector_check CHECK (
        (selector_kind = 'group' AND selector_group_id IS NOT NULL)
        OR (selector_kind IN ('fleet', 'device') AND selector_group_id IS NULL)
    );

GRANT UPDATE (effective_revision, selector_kind, selector_group_id) ON brewfile_execution_history TO brewmdm_app;
