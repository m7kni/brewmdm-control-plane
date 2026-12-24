-- A proposal is recorded before publishing. The same proposal ID links
-- the new branch and the second event with the pull request number.
INSERT INTO public.audit_event_types (event_type) VALUES ('fleet-config.group.proposal');

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_git_proposal_check CHECK (
    CASE WHEN event_type <> 'fleet-config.group.proposal' THEN true
    ELSE (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND data->'schemaVersion' = '1'::jsonb
        AND data - ARRAY['schemaVersion','proposalId','target','baseCommit','pullRequest'] = '{}'::jsonb
        AND jsonb_typeof(data->'proposalId') = 'string'
        AND data->>'proposalId' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        AND jsonb_typeof(data->'baseCommit') = 'string'
        AND data->>'baseCommit' ~ '^[0-9a-f]{40}$'
        AND data->>'target' IN ('base','preprod','prod')
        AND (NOT data ? 'pullRequest' OR (
            jsonb_typeof(data->'pullRequest') = 'number'
            AND data->>'pullRequest' ~ '^[1-9][0-9]*$'))
    ) IS TRUE END
) NOT VALID;
