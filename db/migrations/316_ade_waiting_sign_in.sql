-- brewmdm-migration: 316
-- from-digest: a31f01a15783559b855c04706c8b751956329fc612293fb0f45072d52ffb1143
-- to-digest: 8071cbe6dea6e394fd665298795ec1563c12df4e53453a80dcb758a40893dc54
-- Several browsers can wait for one Mac. Profile reservations still have
-- their own single-winner constraint. The existing serial index orders starts.
DROP INDEX public.mdm_ade_sign_in_attempts_open_serial_idx;
ALTER TABLE public.mdm_ade_sign_in_attempts ADD COLUMN closed_reason text;
ALTER TABLE public.mdm_ade_sign_in_attempts ADD CONSTRAINT mdm_ade_sign_in_closed_reason
    CHECK (closed_reason IS NULL OR (state='abandoned' AND closed_reason IN
        ('expired','interrupted','newer-start','another-issued'))) NOT VALID;
ALTER TABLE public.mdm_ade_sign_in_attempts VALIDATE CONSTRAINT mdm_ade_sign_in_closed_reason;
GRANT UPDATE (closed_reason) ON public.mdm_ade_sign_in_attempts TO brewmdm_app;

-- During handover a 315 start first tries to abandon every waiting browser.
-- Ignore only unreasoned, premature abandonment of a waiting attempt. A 315
-- outage before redirect also leaves its unreturned attempt for expiry or
-- eviction. Explicit failures and signed-in attempts keep their transitions.
CREATE FUNCTION public.keep_waiting_ade_sign_in() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NEW.abandoned_at < OLD.expires_at THEN
        RETURN NULL;
    END IF;
    NEW.closed_reason := 'expired';
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.keep_waiting_ade_sign_in() FROM PUBLIC;
CREATE TRIGGER mdm_ade_keep_waiting BEFORE UPDATE ON public.mdm_ade_sign_in_attempts
    FOR EACH ROW WHEN (OLD.state='started' AND NEW.state='abandoned' AND NEW.closed_reason IS NULL)
    EXECUTE FUNCTION public.keep_waiting_ade_sign_in();

-- Serialize admission with publication, including starts on another node.
-- Hold the key only inside the database transaction, never across OIDC.
CREATE FUNCTION public.ade_sign_in_browsers() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    stamp timestamptz;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('brewmdm.ade.browser/' || NEW.server_id || '/' || NEW.serial_number, 0));
    stamp := clock_timestamp();
    IF TG_OP='UPDATE' THEN
        UPDATE public.mdm_ade_sign_in_attempts
        SET state='abandoned',closed_reason='another-issued',abandoned_at=stamp,
            machineinfo_cms=NULL,browser_binding_sha256=NULL
        WHERE server_id=NEW.server_id AND serial_number=NEW.serial_number
          AND state IN ('started','authenticated');
        RETURN NEW;
    END IF;

    UPDATE public.mdm_ade_sign_in_attempts
    SET state='abandoned',closed_reason='expired',abandoned_at=stamp,
        machineinfo_cms=NULL,browser_binding_sha256=NULL
    WHERE server_id=NEW.server_id AND serial_number=NEW.serial_number
      AND state IN ('started','authenticated') AND expires_at<=stamp;

    IF (SELECT count(*) FROM public.mdm_ade_sign_in_attempts
        WHERE server_id=NEW.server_id AND serial_number=NEW.serial_number
          AND state IN ('started','authenticated')) >= TG_ARGV[0]::integer THEN
        UPDATE public.mdm_ade_sign_in_attempts
        SET state='abandoned',closed_reason='newer-start',abandoned_at=stamp,
            machineinfo_cms=NULL,browser_binding_sha256=NULL
        WHERE id=(SELECT id FROM public.mdm_ade_sign_in_attempts
                  WHERE server_id=NEW.server_id AND serial_number=NEW.serial_number
                    AND state='started' ORDER BY started_at,id LIMIT 1 FOR UPDATE);
        IF NOT FOUND THEN
            RAISE EXCEPTION 'ADE sign-ins are completing'
                USING ERRCODE='23514', CONSTRAINT='mdm_ade_sign_in_capacity';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.ade_sign_in_browsers() FROM PUBLIC;
CREATE TRIGGER mdm_ade_sign_in_start BEFORE INSERT ON public.mdm_ade_sign_in_attempts
    FOR EACH ROW WHEN (NEW.state='started')
    EXECUTE FUNCTION public.ade_sign_in_browsers('5');
CREATE TRIGGER mdm_ade_sign_in_winner AFTER UPDATE ON public.mdm_ade_sign_in_attempts
    FOR EACH ROW WHEN (NEW.state='issued')
    EXECUTE FUNCTION public.ade_sign_in_browsers();
