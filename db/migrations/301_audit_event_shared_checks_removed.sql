-- brewmdm-migration: 301
-- from-digest: ac51b7311b38a2ec0a0385683bbfdc631d6851d35e2a709fceb79a0d302b19eb
-- to-digest: 867130b1a5967c3e70b370bdcc9aa118d3b953a5e43dadb48c971f13dd13d258
-- #4552: the last step. audit_event_types is the closed list of names, and a
-- check for each family holds its rules, so the four checks that repeated every
-- name go. A new event adds its row and its own check from here on.
ALTER TABLE public.audit_events
    DROP CONSTRAINT audit_events_event_type_check,
    DROP CONSTRAINT audit_events_check,
    DROP CONSTRAINT audit_events_actor_subject_check,
    DROP CONSTRAINT audit_events_check2;
