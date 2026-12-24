-- brewmdm-migration: 113
-- from-digest: 9ae7154608e11e1476a8cc53424a64e63e974ca6a806097c8fc43c5492fa43cd
-- to-digest: a9feaffb43b351e01f959705943f049696408b5d42c9b9335e91eb75d2616f71
-- Historical identity and revision survive group deletion. Only the nullable
-- live binding participates in referential integrity and exception coverage.
DROP TRIGGER posture_cohort_exceptions_revoke_once ON posture_cohort_exceptions;
ALTER TABLE posture_cohort_exceptions ADD COLUMN live_group_id uuid;
ALTER TABLE posture_cohort_exceptions ADD COLUMN group_name_snapshot text;
UPDATE posture_cohort_exceptions exception SET live_group_id = exception.group_id,
    group_name_snapshot = revision.name_snapshot
FROM device_group_revisions revision
WHERE revision.group_id = exception.group_id AND revision.revision = exception.group_revision;
ALTER TABLE posture_cohort_exceptions ALTER COLUMN group_name_snapshot SET NOT NULL;
ALTER TABLE posture_cohort_exceptions DROP CONSTRAINT posture_cohort_exceptions_group_id_fkey;
ALTER TABLE posture_cohort_exceptions DROP CONSTRAINT posture_cohort_exceptions_group_id_group_revision_fkey;
-- Fleet-config deletes revisions before the group in one transaction. Defer
-- the binding check until the group's BEFORE DELETE trigger has detached it.
ALTER TABLE posture_cohort_exceptions ADD CONSTRAINT posture_cohort_exceptions_live_revision_fkey
    FOREIGN KEY (live_group_id, group_revision) REFERENCES device_group_revisions(group_id, revision)
    DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE posture_cohort_exceptions ADD CONSTRAINT posture_cohort_exceptions_live_identity_check
    CHECK (live_group_id IS NULL OR live_group_id = group_id);
CREATE INDEX posture_cohort_exceptions_live_group_idx ON posture_cohort_exceptions(live_group_id)
    WHERE live_group_id IS NOT NULL;

-- Inserts always bind to an extant revision and capture its immutable name.
-- Application UPDATE privileges remain restricted to revocation columns.
CREATE FUNCTION posture_cohort_exception_history_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.live_group_id := NEW.group_id;
        SELECT name_snapshot INTO STRICT NEW.group_name_snapshot
        FROM public.device_group_revisions
        WHERE group_id = NEW.group_id AND revision = NEW.group_revision;
    ELSIF NEW.live_group_id IS DISTINCT FROM OLD.live_group_id THEN
        IF NEW.live_group_id IS NOT NULL OR
           (OLD.revoked_at IS NULL AND OLD.expires_at > clock_timestamp()) OR
           (to_jsonb(NEW) - 'live_group_id') IS DISTINCT FROM (to_jsonb(OLD) - 'live_group_id') THEN
            RAISE EXCEPTION 'invalid posture cohort history detachment' USING ERRCODE = 'check_violation';
        END IF;
    ELSE
        IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR
           (to_jsonb(NEW) - 'revoked_at' - 'revoked_by') IS DISTINCT FROM
           (to_jsonb(OLD) - 'revoked_at' - 'revoked_by') THEN
            RAISE EXCEPTION 'posture cohort history is immutable' USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER posture_cohort_exceptions_revoke_once BEFORE INSERT OR UPDATE ON posture_cohort_exceptions
    FOR EACH ROW EXECUTE FUNCTION posture_cohort_exception_history_guard();

-- The group delete already holds the group row lock used by grants. Any live
-- exception, even on an old revision, blocks deletion. Closed history detaches
-- before the group's deferred revision binding is checked; it never cascades away.
CREATE FUNCTION posture_cohort_detach_deleted_group() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.posture_cohort_exceptions
               WHERE live_group_id = OLD.id AND revoked_at IS NULL AND expires_at > clock_timestamp()) THEN
        RAISE EXCEPTION 'group has live posture cohort exceptions' USING ERRCODE = 'foreign_key_violation';
    END IF;
    UPDATE public.posture_cohort_exceptions SET live_group_id = NULL WHERE live_group_id = OLD.id;
    RETURN OLD;
END
$$;
REVOKE ALL ON FUNCTION posture_cohort_exception_history_guard() FROM PUBLIC;
REVOKE ALL ON FUNCTION posture_cohort_detach_deleted_group() FROM PUBLIC;
CREATE TRIGGER posture_cohort_detach_deleted_group BEFORE DELETE ON device_groups
    FOR EACH ROW EXECUTE FUNCTION posture_cohort_detach_deleted_group();
