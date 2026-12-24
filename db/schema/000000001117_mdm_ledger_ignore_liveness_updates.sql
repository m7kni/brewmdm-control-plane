DROP TRIGGER mdm_cohort_source_movement ON managed_endpoints;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR DELETE ON managed_endpoints FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_update AFTER UPDATE ON managed_endpoints FOR EACH ROW WHEN ((to_jsonb(OLD) - 'last_seen_at'::text) IS DISTINCT FROM (to_jsonb(NEW) - 'last_seen_at'::text)) EXECUTE FUNCTION record_mdm_cohort_source_movement();
DROP TRIGGER mdm_cohort_source_movement ON mdm_enrolments;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR DELETE ON mdm_enrolments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_update AFTER UPDATE ON mdm_enrolments FOR EACH ROW WHEN ((to_jsonb(OLD) - 'last_seen_at'::text) IS DISTINCT FROM (to_jsonb(NEW) - 'last_seen_at'::text)) EXECUTE FUNCTION record_mdm_cohort_source_movement();
