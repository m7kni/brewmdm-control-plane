INSERT INTO public.audit_event_types(event_type) VALUES ('oidc.emergency.acknowledged');

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_emergency_acknowledgement_check CHECK (
    (event_type <> 'oidc.emergency.acknowledged' OR (
        actor_user_id IS NOT NULL
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND data = '{}'::jsonb
    )) IS TRUE
) NOT VALID;
ALTER TABLE public.audit_events VALIDATE CONSTRAINT audit_events_emergency_acknowledgement_check;

CREATE UNIQUE INDEX audit_events_emergency_acknowledgement_subject_idx
    ON public.audit_events (subject_id)
    WHERE event_type = 'oidc.emergency.acknowledged';

CREATE INDEX audit_events_emergency_use_recent_idx
    ON public.audit_events (occurred_at DESC, id DESC)
    WHERE event_type IN ('oidc.emergency.signed-in', 'oidc.emergency.elevated');
