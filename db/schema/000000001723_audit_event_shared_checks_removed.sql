-- #4552: the last step. audit_event_types is the closed list of names, and a
-- check for each family holds its rules, so the four checks that repeated every
-- name go. A new event adds its row and its own check from here on.
ALTER TABLE public.audit_events
    DROP CONSTRAINT audit_events_event_type_check,
    DROP CONSTRAINT audit_events_check,
    DROP CONSTRAINT audit_events_actor_subject_check,
    DROP CONSTRAINT audit_events_check2;
