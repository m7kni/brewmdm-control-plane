-- One durable wake per enrolment coalesces commands independently of command
-- execution attempts. Lease tokens fence workers; generations fence new work.
CREATE TABLE mdm_push_dispatch (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    generation bigint NOT NULL DEFAULT 1 CHECK (generation > 0),
    due_at timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 8),
    lease_id uuid,
    lease_until timestamptz,
    CHECK ((lease_id IS NULL) = (lease_until IS NULL))
);
CREATE INDEX mdm_push_dispatch_due_idx ON mdm_push_dispatch(due_at, enrolment_id);
REVOKE ALL ON mdm_push_dispatch FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON mdm_push_dispatch TO brewmdm_app;

CREATE FUNCTION mdm_schedule_push(target uuid) RETURNS void
LANGUAGE sql AS $$
    INSERT INTO public.mdm_push_dispatch(enrolment_id, due_at)
    SELECT target, clock_timestamp() + (0.1 + random()) * interval '1 second'
    WHERE EXISTS (
        SELECT 1 FROM public.mdm_enrolments e
        WHERE e.id = target AND e.enabled AND NOT e.checked_out
    ) AND EXISTS (
        SELECT 1 FROM public.mdm_enrolment_queue q
        JOIN public.mdm_commands c ON c.id = q.command_id
        WHERE q.enrolment_id = target AND q.state = 'queued'
          AND c.expires_at > clock_timestamp()
    )
    ON CONFLICT (enrolment_id) DO UPDATE SET
        generation = mdm_push_dispatch.generation + 1,
        due_at = LEAST(mdm_push_dispatch.due_at, EXCLUDED.due_at),
        attempts = 0;
$$;
REVOKE ALL ON FUNCTION mdm_schedule_push(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_schedule_push(uuid) TO brewmdm_app;

CREATE FUNCTION mdm_queue_wakes_push() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR OLD.state IS DISTINCT FROM NEW.state THEN
        IF NEW.state = 'queued' THEN
            PERFORM public.mdm_schedule_push(NEW.enrolment_id);
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mdm_queue_wakes_push() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_queue_wakes_push() TO brewmdm_app;
CREATE TRIGGER mdm_queue_wakes_push
AFTER INSERT OR UPDATE OF state ON mdm_enrolment_queue
FOR EACH ROW EXECUTE FUNCTION mdm_queue_wakes_push();

CREATE FUNCTION mdm_token_update_wakes_push() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.enabled AND NOT NEW.checked_out AND (
        OLD.enabled IS DISTINCT FROM NEW.enabled
        OR OLD.token_update_tally IS DISTINCT FROM NEW.token_update_tally
        OR OLD.topic IS DISTINCT FROM NEW.topic
        OR OLD.token_hex IS DISTINCT FROM NEW.token_hex
        OR OLD.push_magic IS DISTINCT FROM NEW.push_magic
    ) THEN
        PERFORM public.mdm_schedule_push(NEW.id);
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION mdm_token_update_wakes_push() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_token_update_wakes_push() TO brewmdm_app;
CREATE TRIGGER mdm_token_update_wakes_push
AFTER UPDATE OF enabled, token_update_tally, topic, token_hex, push_magic ON mdm_enrolments
FOR EACH ROW EXECUTE FUNCTION mdm_token_update_wakes_push();
