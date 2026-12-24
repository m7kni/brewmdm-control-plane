package schema_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The group rule fact step (#1570) starts at the exact preceding schema. A
// stored verdict keeps its row and carries no evaluation until a sweep renews
// it, every table a rule reads becomes a cohort source under the publication
// fence, and an upgraded catalogue equals a fresh one. The step is found by what
// it does, so the test survives renumbering.
func TestGroupRuleFactFencesMigrationFromExactPredecessor(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.Contains(step.SQL, []byte("ADD COLUMN evaluated_at timestamptz")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable predecessor precedes the group rule fact step")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != current.Steps[index-1].ToDigest || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("the group rule fact step predecessor is not the exact preceding schema")
	}
	sources := []string{"advisory_findings", "advisory_package_assessments", "advisory_refreshes", "custom_attribute_definition_sets", "custom_attribute_reports", "custom_attribute_values", "posture_rule_result_states", "posture_verdict_states"}

	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	pool := h.MigrationPool()
	registered := func() []string {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT source_name FROM mdm_cohort_source_registry ORDER BY source_name COLLATE "C"`)
		if err != nil {
			t.Fatal(err)
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return names
	}
	before := registered()
	for _, source := range sources {
		if slices.Contains(before, source) {
			t.Fatalf("the predecessor already registers %s", source)
		}
	}
	channel, enrolment := "migration-"+uuid.NewString(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES ($1,'macos','Mac','macOS','15.6',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, enrolment, channel)
	exec(`INSERT INTO posture_verdict_states (enrolment_id,policy_id,state,decisive_state,changed_at) VALUES ($1,'macos','compliant','compliant',clock_timestamp())`, enrolment)
	exec(`INSERT INTO posture_rule_result_states (enrolment_id,rule_id,state,changed_at) VALUES ($1,'firewall','compliant',clock_timestamp())`, enrolment)

	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh schema\n got: %x\nwant: %x", got, fresh)
	}
	var state string
	var unevaluated, rule bool
	if err := pool.QueryRow(ctx, `SELECT state,evaluated_at IS NULL AND authentication_generation IS NULL,EXISTS(SELECT 1 FROM posture_rule_result_states WHERE enrolment_id=$1) FROM posture_verdict_states WHERE enrolment_id=$1`, enrolment).Scan(&state, &unevaluated, &rule); err != nil || state != "compliant" || !unevaluated || !rule {
		t.Fatalf("stored verdict after upgrade = %q unevaluated=%v rule=%v err=%v", state, unevaluated, rule, err)
	}
	want := append(slices.Clone(before), sources...)
	slices.Sort(want)
	if got := registered(); !slices.Equal(got, want) {
		t.Fatalf("registry = %v, want the predecessor's and the eight rule sources", got)
	}
	app := h.ApplicationPool()
	if _, err := app.Exec(ctx, `UPDATE posture_verdict_states SET evaluated_at=clock_timestamp(),authentication_generation=gen_random_uuid() WHERE enrolment_id=$1`, enrolment); err != nil {
		t.Fatalf("application renewal: %v", err)
	}
	if _, err := app.Exec(ctx, `UPDATE posture_verdict_states SET evaluated_at='infinity' WHERE enrolment_id=$1`, enrolment); err == nil {
		t.Fatal("accepted an infinite evaluation time")
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT lock_mdm_cohort_sources()`); err != nil {
		t.Fatalf("application fence: %v", err)
	}
	var locked int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN mdm_cohort_source_registry r ON l.relation=('public.'||r.source_name)::regclass WHERE l.pid=pg_backend_pid() AND l.mode='ShareLock' AND l.granted`).Scan(&locked); err != nil || locked != len(want) {
		t.Fatalf("fence locks = %d, want %d, err %v", locked, len(want), err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	for _, source := range sources {
		_, err := pool.Exec(ctx, `TRUNCATE `+source+` CASCADE`)
		var refusal *pgconn.PgError
		if !errors.As(err, &refusal) || refusal.Code != "P0001" {
			t.Fatalf("truncating %s = %v, want the source refusal", source, err)
		}
	}
}
