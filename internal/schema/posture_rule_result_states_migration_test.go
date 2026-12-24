package schema_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The per-rule posture result step (#1570) starts at the exact preceding
// schema and only adds posture_rule_result_states beside the verdict table.
// An upgraded catalogue equals a fresh one, an existing verdict keeps its
// row, and a rule result cascades with its verdict. The step is found by the
// table it creates, so the test survives renumbering.
func TestPostureRuleResultStatesMigrationFromExactPredecessor(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("CREATE TABLE posture_rule_result_states")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the posture rule result step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the posture rule result step predecessor is not the exact preceding schema")
	}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	pool := h.MigrationPool()
	channel, enrolment := "migration-"+uuid.NewString(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES ($1,'macos','Mac','macOS','15.6',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, enrolment, channel)
	exec(`INSERT INTO posture_verdict_states (enrolment_id,policy_id,state,decisive_state,changed_at) VALUES ($1,'macos','non-compliant','non-compliant',clock_timestamp())`, enrolment)
	if _, err := pool.Exec(ctx, `INSERT INTO posture_rule_result_states (enrolment_id,rule_id,state,changed_at) VALUES ($1,'firewall','compliant',clock_timestamp())`, enrolment); err == nil {
		t.Fatal("the predecessor already has posture rule results")
	}
	owner, endpoint := uuid.New(), uuid.New()
	exec(`INSERT INTO users (id, role, state) VALUES ($1, 'owner', 'active')`, owner)
	exec(`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, authority_version, created_at) VALUES ($1, 'Fixture Mac', 'test', 'active', $2, 1, clock_timestamp())`, endpoint, owner)
	collected := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	exec(`INSERT INTO custom_attribute_values (device_id,definition_id,value_type,value,collected_at,accepted_at) VALUES ($1,$2,'string','"x"',$4,clock_timestamp()),($1,$3,'string','"y"',$5,clock_timestamp())`, endpoint, uuid.New(), uuid.New(), collected.Add(-time.Hour), collected)
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	var reported time.Time
	if err := pool.QueryRow(ctx, `SELECT collected_at FROM custom_attribute_reports WHERE device_id=$1`, endpoint).Scan(&reported); err != nil || !reported.Equal(collected) {
		t.Fatalf("backfilled report = %v, %v; want the latest stored collection", reported, err)
	}
	var verdict string
	if err := pool.QueryRow(ctx, `SELECT state FROM posture_verdict_states WHERE enrolment_id=$1`, enrolment).Scan(&verdict); err != nil || verdict != "non-compliant" {
		t.Fatalf("verdict after upgrade = %q, %v", verdict, err)
	}
	app := h.ApplicationPool()
	if _, err := app.Exec(ctx, `INSERT INTO posture_rule_result_states (enrolment_id,rule_id,state,changed_at) VALUES ($1,'storage-encryption','non-compliant',clock_timestamp())`, enrolment); err != nil {
		t.Fatalf("application insert: %v", err)
	}
	for _, bad := range []string{`('Bad Rule','compliant')`, `('firewall','passing')`} {
		if _, err := app.Exec(ctx, `INSERT INTO posture_rule_result_states (enrolment_id,rule_id,state,changed_at) SELECT $1,rule,state,clock_timestamp() FROM (VALUES `+bad+`) AS v(rule,state)`, enrolment); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	exec(`DELETE FROM posture_verdict_states WHERE enrolment_id=$1`, enrolment)
	var left int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM posture_rule_result_states WHERE enrolment_id=$1`, enrolment).Scan(&left); err != nil || left != 0 {
		t.Fatalf("rule results left after their verdict = %d, %v", left, err)
	}
}
