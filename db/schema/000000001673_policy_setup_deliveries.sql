-- #2560: An authenticated fetch can deliver the same signed revision in another
-- setup scope. The new evidence follows first-delivery retention, not MDM
-- enrolment or authentication-witness retention.
CREATE TABLE policy_setup_deliveries (
    delivery_id uuid PRIMARY KEY CHECK (delivery_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    endpoint_id uuid NOT NULL,
    effective_revision bigint NOT NULL CHECK (effective_revision > 0),
    enrolment_id uuid NOT NULL CHECK (enrolment_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    authentication_generation uuid NOT NULL CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'::uuid),
    delivered_at timestamptz NOT NULL,
    UNIQUE (endpoint_id, effective_revision, enrolment_id, authentication_generation),
    UNIQUE (delivery_id, endpoint_id, effective_revision),
    FOREIGN KEY (endpoint_id, effective_revision)
        REFERENCES policy_delivery_records (endpoint_id, effective_revision) ON DELETE CASCADE
);
REVOKE ALL ON policy_setup_deliveries FROM PUBLIC;
GRANT SELECT, INSERT ON policy_setup_deliveries TO brewmdm_app;

-- Keep both receipt paths disjoint and leave historical rows untouched.
ALTER TABLE policy_application_acknowledgements
    ADD COLUMN policy_delivery_id uuid,
    ADD CONSTRAINT policy_application_acknowledgements_scoped_delivery_fkey
        FOREIGN KEY (policy_delivery_id, endpoint_id, effective_revision)
        REFERENCES policy_setup_deliveries (delivery_id, endpoint_id, effective_revision) ON DELETE CASCADE,
    ADD CONSTRAINT policy_application_acknowledgements_delivery_binding_check
        CHECK (policy_delivery_id IS NULL OR (setup_enrolment_id IS NULL AND setup_authentication_generation IS NULL));

CREATE INDEX policy_application_acknowledgements_scoped_delivery_idx
    ON policy_application_acknowledgements (policy_delivery_id, endpoint_id, effective_revision)
    WHERE policy_delivery_id IS NOT NULL;
