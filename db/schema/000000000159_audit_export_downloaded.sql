-- Keep the durable artifact-download event tied to its authenticated requester
-- and the immutable export artifact. The complete event vocabulary is rebuilt
-- from the original declaration, so this preserves the constraint for existing
-- schema states as well as a fresh application.
ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_export_downloaded_actor_subject_check CHECK (
        event_type <> 'export.downloaded'
        OR (actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
    );
