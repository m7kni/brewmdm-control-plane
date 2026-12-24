package cohort

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/google/uuid"
)

// A group rule decides a cohort, so a movement of anything a rule reads after
// the preview refuses its publication, and the publication fence locks it
// (#1570). Renewing a posture verdict's evaluation time alone is no movement.
func TestFenceRefusesMovementOfEveryInventoryRuleSource(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	endpoint := enrolmentEndpoint(t, h, enrolment)
	app := h.ApplicationPool()
	observation, refresh, definition := uuid.New(), uuid.New(), uuid.New()
	digest := bytes.Repeat([]byte{7}, 32)
	seed := func(sql string, args ...any) {
		t.Helper()
		if _, err := app.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	seed(`INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp())`, endpoint, digest)
	seed(`INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome) VALUES ($1,$2,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),'test','test','fence',$3,true,'baseline')`, endpoint, observation, digest)
	for _, write := range []struct {
		table, sql string
		args       []any
	}{
		{"advisory_refreshes", `INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES ($1,'osv','available',clock_timestamp(),clock_timestamp(),clock_timestamp())`, []any{refresh}},
		{"advisory_package_assessments", `INSERT INTO advisory_package_assessments (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version) VALUES ($1,$2,$3,'cask','','firefox','133.0','findings','test','firefox','curated','fixture','1')`, []any{refresh, endpoint, observation}},
		{"advisory_findings", `INSERT INTO advisory_findings (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,source,mapping_confidence) VALUES ($1,$2,$3,'cask','','firefox','133.0','OSV-FIXTURE-1','HIGH','[]'::jsonb,'osv.dev','curated')`, []any{refresh, endpoint, observation}},
		{"custom_attribute_definition_sets", `INSERT INTO custom_attribute_definition_sets (id,revision,canonical_document,created_by_user_id,created_at) VALUES (gen_random_uuid(),1,'\x01',$1,clock_timestamp())`, []any{owner.UserID}},
		{"custom_attribute_scripts", `INSERT INTO custom_attribute_scripts (definition_id,revision,script_id,set_id,created_at) SELECT $1,1,gen_random_uuid(),id,clock_timestamp() FROM custom_attribute_definition_sets WHERE revision=1`, []any{definition}},
		{"custom_attribute_values", `INSERT INTO custom_attribute_values (device_id,definition_id,value_type,value,collected_at,accepted_at) VALUES ($1,$2,'string','"x"',clock_timestamp(),clock_timestamp())`, []any{endpoint, definition}},
		{"custom_attribute_admin_values", `INSERT INTO custom_attribute_admin_values (subject_kind,subject_id,definition_id,enrolment_id,value_type,value,updated_at) VALUES ('enrolment',$1,$2,$1,'string','"pilot"',clock_timestamp())`, []any{enrolment, definition}},
		{"custom_attribute_reports", `INSERT INTO custom_attribute_reports (device_id,collected_at,accepted_at) VALUES ($1,clock_timestamp(),clock_timestamp())`, []any{endpoint}},
		{"mdm_migration_wave_devices", `WITH wave AS (INSERT INTO mdm_migration_waves (id,name,created_by_user_id,created_at,updated_at) VALUES (gen_random_uuid(),'Fence wave',$1,now(),now()) RETURNING id) INSERT INTO mdm_migration_wave_devices (wave_id,serial_number,added_by_user_id,added_at) SELECT id,'FIXTURE0001',$1,now() FROM wave`, []any{owner.UserID}},
		{"posture_verdict_states", `INSERT INTO posture_verdict_states (enrolment_id,policy_id,state,decisive_state,changed_at) VALUES ($1,'macos','compliant','compliant',clock_timestamp())`, []any{enrolment}},
		{"posture_rule_result_states", `INSERT INTO posture_rule_result_states (enrolment_id,rule_id,state,changed_at) VALUES ($1,'firewall','compliant',clock_timestamp())`, []any{enrolment}},
		{"posture_verdict_states", `UPDATE posture_verdict_states SET state='non-compliant',decisive_state='non-compliant',evaluated_at=clock_timestamp() WHERE enrolment_id=$1`, []any{enrolment}},
		{"posture_verdict_states", `UPDATE posture_verdict_states SET authentication_generation=gen_random_uuid(),evaluated_at=clock_timestamp() WHERE enrolment_id=$1`, []any{enrolment}},
	} {
		preview, err := service.Preview(ctx, owner, request)
		if err != nil {
			t.Fatal(err)
		}
		before := movementCount(t, h, write.table)
		seed(write.sql, write.args...)
		if got := movementCount(t, h, write.table); got != before+1 {
			t.Fatalf("%s recorded %d movements, want 1", write.table, got-before)
		}
		if _, err = service.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrConflict) {
			t.Fatalf("publish after %s moved = %v, want conflict", write.table, err)
		}
		assertNoPublication(ctx, t, app)
	}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	before := movementCount(t, h, "posture_verdict_states")
	seed(`UPDATE posture_verdict_states SET evaluated_at=clock_timestamp() WHERE enrolment_id=$1`, enrolment)
	if got := movementCount(t, h, "posture_verdict_states"); got != before {
		t.Fatalf("a renewed verdict recorded %d movements, want none", got-before)
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err != nil {
		t.Fatalf("publish after a renewed verdict: %v", err)
	}
}

// The rule evaluator's own SQL names the tables a rule reads, so a new fact's
// table cannot miss the fence. The exceptions are read for something else.
func TestEveryTableTheRuleEvaluatorReadsIsACohortSource(t *testing.T) {
	t.Parallel()
	elsewhere := []string{"device_group_rule_evaluations"} // who edited the rule
	statement := regexp.MustCompile("(?s)`[^`]*`")
	relation := regexp.MustCompile(`(?:FROM|JOIN)\s+([a-z][a-z0-9_]+)`)
	read := map[string]bool{}
	for _, name := range []string{"dynamic.go", "agentless.go", "inventory_facts.go", "mdm_facts.go"} {
		source, err := fs.ReadFile(os.DirFS("../../groups"), name)
		if err != nil {
			t.Fatal(err)
		}
		for _, sql := range statement.FindAll(source, -1) {
			for _, match := range relation.FindAllSubmatch(sql, -1) {
				read[string(match[1])] = true
			}
		}
	}
	for _, probe := range []string{"posture_verdict_states", "advisory_findings", "custom_attribute_values", "custom_attribute_admin_values", "managed_endpoints"} {
		if !read[probe] {
			t.Fatalf("the scan did not find %s", probe)
		}
	}
	for table := range read {
		if table == "jsonb_array_elements" || table == "latest" || slices.Contains(elsewhere, table) {
			continue
		}
		if !slices.Contains(sourceTables, "public."+table) {
			t.Errorf("a group rule reads %s, which is not a cohort source", table)
		}
	}
}
