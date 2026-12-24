package advisory

import (
	"testing"

	"github.com/google/uuid"
)

// Deleting a group or an enrolment must not be blocked by, and must not
// silently remove, append-only advisory history (#3426).

func TestGroupDeletionIsNotBlockedByItsRiskAcceptance(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, h)
	group, acceptance := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `WITH created AS (
INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
VALUES ($1,'Fixture group',1,$2,statement_timestamp(),statement_timestamp()) RETURNING id
) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
SELECT id,1,'Fixture group',decode(repeat('12',32),'hex'),$2,statement_timestamp() FROM created`, group, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_risk_acceptances(id,advisory_id,group_id,reason,accepted_at,expires_at)
VALUES ($1,'CVE-2099-3426',$2,'fixture',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 day')`, acceptance, group); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `SELECT fleet_config_delete_resource('group',$1)`, group); err != nil {
		t.Fatalf("delete a group that has a risk acceptance: %v", err)
	}
	var kept, groupGone bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM advisory_risk_acceptances WHERE id=$1),
NOT EXISTS (SELECT 1 FROM device_groups WHERE id=$2)`, acceptance, group).Scan(&kept, &groupGone); err != nil || !kept || !groupGone {
		t.Fatalf("acceptance kept=%t group deleted=%t, err=%v; want both true", kept, groupGone, err)
	}
	// A deleted group has no members, so its acceptance matches nobody.
	var matches bool
	if err := pool.QueryRow(ctx, `SELECT advisory_risk_scope_matches(NULL,NULL,$1,$2,'formula','homebrew/core','curl',clock_timestamp())`, group, uuid.New()).Scan(&matches); err != nil || matches {
		t.Fatalf("deleted group scope matches = %t, err = %v; want false", matches, err)
	}
}

func TestEnrolmentDeletionKeepsAdvisoryFindingTransitions(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	enrolment, refresh := uuid.New(), uuid.New()
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES('fixture-mac','macos','Mac',gen_random_uuid())`, nil},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'fixture-mac','fixture-mac','device','fixture','fixture','a0',true,1)`, []any{enrolment}},
		{`INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'osv','available',clock_timestamp(),clock_timestamp(),clock_timestamp())`, []any{refresh}},
		{`INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at,first_detection_known)
VALUES($1,$2,'mdm-app','','org.example.app','CVE-2099-3426','detected','["1"]'::jsonb,clock_timestamp(),true)`, []any{refresh, enrolment}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolments WHERE id=$1`, enrolment); err != nil {
		t.Fatalf("delete an enrolment that has finding transitions: %v", err)
	}
	var kept int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM advisory_finding_transitions WHERE device_id=$1`, enrolment).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("transitions kept after enrolment deletion = %d, err = %v; want 1", kept, err)
	}
}

func TestCatalogueInventoryCitationCheckIsValidated(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	var validated bool
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT convalidated FROM pg_constraint
WHERE conrelid='mdm_package_catalogue_delivery_attempts'::regclass AND conname='mdm_catalogue_attempt_inventory_citation_check'`).Scan(&validated); err != nil || !validated {
		t.Fatalf("citation check validated = %t, err = %v; want a validated constraint on a fresh database", validated, err)
	}
}
