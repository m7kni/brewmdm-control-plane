-- An agent may set the role of a provisioned group. In that case the
-- provisioning ledger records its credential ID. Rotation stays personal.
ALTER TABLE public.scim_provisioning_audit_events
    DROP CONSTRAINT scim_provisioning_audit_events_actor_kind_check,
    ADD CONSTRAINT scim_provisioning_audit_events_actor_kind_check CHECK (
        actor_kind IN ('browser-user', 'scim-credential')
        OR (actor_kind = 'api-token' AND operation = 'mapping.set')
    );
