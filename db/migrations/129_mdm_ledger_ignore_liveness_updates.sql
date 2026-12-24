-- brewmdm-migration: 129
-- from-digest: 125ff263651d2e85c2309f05bd0a43a68a657cfa7e04eaff43ada6412421272e
-- to-digest: 62b289c736501c32a7942bab8eb3eb91cec268f5a5dfee4edd318471a570b154

DROP TRIGGER mdm_cohort_source_movement ON managed_endpoints;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR DELETE ON managed_endpoints FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_update AFTER UPDATE ON managed_endpoints FOR EACH ROW WHEN ((to_jsonb(OLD) - 'last_seen_at'::text) IS DISTINCT FROM (to_jsonb(NEW) - 'last_seen_at'::text)) EXECUTE FUNCTION record_mdm_cohort_source_movement();
DROP TRIGGER mdm_cohort_source_movement ON mdm_enrolments;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR DELETE ON mdm_enrolments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_update AFTER UPDATE ON mdm_enrolments FOR EACH ROW WHEN ((to_jsonb(OLD) - 'last_seen_at'::text) IS DISTINCT FROM (to_jsonb(NEW) - 'last_seen_at'::text)) EXECUTE FUNCTION record_mdm_cohort_source_movement();
