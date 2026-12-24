package schema_test

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Migration 299 gives each family of audit events its own check (#4552). The
// four shared checks, which migration 301 drops, still apply after it.

// auditFamilyChecks are the checks that migration 299 adds or restates.
var auditFamilyChecks = []string{
	"audit_events_device_lifecycle_check",
	"audit_events_device_message_and_directory_check",
	"audit_events_fleet_config_apply_check",
	"audit_events_homebrew_check",
	"audit_events_housekeeping_check",
	"audit_events_identity_check",
	"audit_events_library_check",
	"audit_events_mdm_ade_onboarding_check",
	"audit_events_mdm_alarm_check",
	"audit_events_mdm_filevault_check",
	"audit_events_mdm_profile_check",
	"audit_events_operation_check",
	"audit_events_package_taxonomy_override_check",
	"audit_events_preauthorized_enrolment_check",
	"audit_events_role_evidence_check",
}

// installAuditVerdict creates a function that returns the names of the checks
// that refuse a row, as an insert would find them. A predicate that raises an
// error refuses the row too.
func installAuditVerdict(ctx context.Context, t *testing.T, h *testdb.Harness, function string, checks map[string]string) {
	t.Helper()
	var refusals []string
	for _, name := range slices.Sorted(maps.Keys(checks)) {
		refusals = append(refusals, fmt.Sprintf("CASE WHEN (%s) IS FALSE THEN '%s' END", checks[name], name))
	}
	mustExec(ctx, t, h.AdminPool(), fmt.Sprintf(`CREATE FUNCTION %s(event_type text,actor_user_id uuid,actor_device_id uuid,subject_id uuid,data jsonb,
 id uuid DEFAULT '00000009-0000-4000-8000-000000000009',occurred_at timestamptz DEFAULT '%s') RETURNS text[] LANGUAGE plpgsql AS $verdict$
BEGIN RETURN array_remove(ARRAY[%s]::text[],NULL); EXCEPTION WHEN OTHERS THEN RETURN ARRAY['error '||SQLSTATE]; END $verdict$`,
		function, auditRowTime, strings.Join(refusals, ",\n")))
}

// installAuditProbes stores the valid rows, and each of them with other actors
// and subjects, with a key missing or added, and with every key set to null, to
// other types and to the values that the key has in any other event.
func installAuditProbes(ctx context.Context, t *testing.T, h *testdb.Harness, rows map[string][]auditEventRow) {
	t.Helper()
	admin := h.AdminPool()
	mustExec(ctx, t, admin, `CREATE TABLE audit_valid_row(event_type text,actor uuid,device uuid,subject uuid,data jsonb)`)
	for _, name := range slices.Sorted(maps.Keys(rows)) {
		for _, row := range rows[name] {
			mustExec(ctx, t, admin, `INSERT INTO audit_valid_row VALUES($1,$2,$3,$4,$5::jsonb)`, name, row.Actor, row.Device, row.Subject, string(row.Data))
		}
	}
	mustExec(ctx, t, admin, fmt.Sprintf(`CREATE TABLE audit_probe AS
WITH replacement(key,value) AS (
    SELECT DISTINCT member.key,member.value FROM audit_valid_row,jsonb_each(data) AS member
    UNION SELECT DISTINCT member.key,generic.value FROM audit_valid_row,jsonb_each(data) AS member,(VALUES
        ('null'::jsonb),('0'),('1'),('-1'),('1.5'),('true'),('false'),('""'),('"x"'),('[]'),('{}'),('["x"]')) AS generic(value)
), person(id) AS (VALUES (NULL::uuid),('%s'),('%s'),('%s'))
SELECT event_type,actor,device,subject,data,'valid' AS change FROM audit_valid_row
UNION ALL SELECT event_type,actor,device,subject,'{}','no data' FROM audit_valid_row
UNION ALL SELECT event_type,actor,device,subject,'[]','array' FROM audit_valid_row
UNION ALL SELECT event_type,actor,device,subject,data||'{"unexpected":1}','extra key' FROM audit_valid_row
UNION ALL SELECT event_type,actor,device,subject,data-key,key||' missing' FROM audit_valid_row,jsonb_object_keys(data) AS key
UNION ALL SELECT event_type,actor,device,subject,data||jsonb_build_object(key,value),key||'='||value::text
    FROM audit_valid_row,jsonb_object_keys(data) AS present JOIN replacement ON key=present
UNION ALL SELECT event_type,a.id,d.id,s.id,data,'other people' FROM audit_valid_row,person a,person d,person s`,
		auditRowSubject, auditRowActor, auditRowDevice))
}

func queryAuditStrings(ctx context.Context, t *testing.T, h *testdb.Harness, sql string, args ...any) []string {
	t.Helper()
	rows, err := h.AdminPool().Query(ctx, sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	values, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return values
}

func TestAuditEventFamilyChecksMigration299(t *testing.T) {
	ctx := t.Context()
	h := startEmptyParallel(t)
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "299")
	target := auditSchemaAfter(t, current, index)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)

	fingerprinttest.Apply(ctx, t, h, before)
	rows := auditEventRows(t)
	writeAuditEventRows(ctx, t, h, rows)
	stored, oldChecks := storedAuditEvents(ctx, t, h), auditChecks(ctx, t, h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if storedAuditEvents(ctx, t, h) != stored {
		t.Error("the upgrade rewrote a stored audit row")
	}
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Error("fresh and upgraded catalogues differ")
	}

	newChecks := auditChecks(ctx, t, h)
	for _, name := range auditSharedChecks {
		if oldChecks[name] == "" || oldChecks[name] != newChecks[name] {
			t.Errorf("migration 299 changed the shared check %s", name)
		}
		delete(newChecks, name)
	}
	var changed []string
	for name, predicate := range newChecks {
		if oldChecks[name] != predicate {
			changed = append(changed, name)
		}
	}
	if slices.Sort(changed); !slices.Equal(changed, auditFamilyChecks) {
		t.Fatalf("migration 299 changed the checks %v", changed)
	}
	assertAuditVerdictsKept(ctx, t, h, rows, oldChecks, newChecks)
}

// assertAuditVerdictsKept compares the old checks with the new ones, which lack
// the four shared checks. They must agree on every probe but the ones named here.
// Most checks are the same on both sides, so they matter only where the others
// disagree or where a single check refuses.
func assertAuditVerdictsKept(ctx context.Context, t *testing.T, h *testdb.Harness, rows map[string][]auditEventRow, oldChecks, newChecks map[string]string) {
	t.Helper()
	oldChecks, newChecks, sameChecks := maps.Clone(oldChecks), maps.Clone(newChecks), map[string]string{}
	for name, predicate := range newChecks {
		if oldChecks[name] == predicate {
			sameChecks[name] = predicate
			delete(oldChecks, name)
			delete(newChecks, name)
		}
	}
	installAuditVerdict(ctx, t, h, "audit_verdict_old", oldChecks)
	installAuditVerdict(ctx, t, h, "audit_verdict_new", newChecks)
	installAuditVerdict(ctx, t, h, "audit_verdict_same", sameChecks)
	installAuditProbes(ctx, t, h, rows)
	mustExec(ctx, t, h.AdminPool(), `CREATE TABLE audit_verdict AS SELECT *,
 audit_verdict_old(event_type,actor,device,subject,data) AS old,audit_verdict_new(event_type,actor,device,subject,data) AS new FROM audit_probe`)
	mustExec(ctx, t, h.AdminPool(), `CREATE VIEW audit_difference AS SELECT event_type,change,old,new FROM audit_verdict
 WHERE CASE WHEN (old='{}')<>(new='{}') THEN audit_verdict_same(event_type,actor,device,subject,data)='{}' ELSE false END`)
	if refused := queryAuditStrings(ctx, t, h, `SELECT event_type||' '||(old||new)::text FROM audit_verdict
 WHERE change='valid' AND (old||new||audit_verdict_same(event_type,actor,device,subject,data))<>'{}'`); len(refused) != 0 {
		t.Fatalf("a valid row is refused: %v", refused)
	}

	// The shared checks accepted a rule that evaluates to NULL. No code writes
	// these rows, and the family checks refuse them.
	const taxonomy = "package.taxonomy.override.changed"
	want := []string{
		"device.authentication.anomaly anomalyClass=null",
		"device.authentication.anomaly ceremony=null",
		"device.authentication.anomaly disposition=null",
		"device.authentication.anomaly expected=null",
		"device.authentication.anomaly observed=null",
		"mdm.ade.onboarding.abandoned reason=null",
		"mdm.ade.onboarding.candidate-validated reason=null",
		"mdm.ade.onboarding.completed reason=null",
		"mdm.ade.onboarding.refused reason=null",
		"mdm.ade.onboarding.started reason=null",
		"onboarding.dismissed other people",
	}
	got := queryAuditStrings(ctx, t, h, `SELECT DISTINCT event_type||' '||change FROM audit_difference WHERE event_type<>$1`, taxonomy)
	if slices.Sort(got); !slices.Equal(got, want) {
		t.Errorf("old and new checks differ on %v, want %v", got, want)
	}
	if loosened := queryAuditStrings(ctx, t, h, `SELECT DISTINCT event_type||' '||change FROM audit_difference WHERE new='{}'`); len(loosened) != 0 {
		t.Errorf("the new checks accept rows that the old ones refused: %v", loosened)
	}

	// Without any one of these checks some refusal is lost, so the comparison
	// above would find a rule that did not move.
	for _, name := range auditFamilyChecks {
		if alone := queryAuditStrings(ctx, t, h, `SELECT event_type FROM audit_verdict
 WHERE CASE WHEN old<>'{}' AND new=ARRAY[$1] THEN audit_verdict_same(event_type,actor,device,subject,data)='{}' ELSE false END LIMIT 1`, name); len(alone) == 0 {
			t.Errorf("no probe depends on %s", name)
		}
	}

	// The category rule is new. It accepts another person, and other valid
	// values, but no other shape.
	accepted := queryAuditStrings(ctx, t, h, `SELECT DISTINCT change FROM audit_verdict
 WHERE event_type=$1 AND new='{}' AND data<>(SELECT data FROM audit_valid_row WHERE event_type=$1)`, taxonomy)
	slices.Sort(accepted)
	if want := []string{`afterTags=["x"]`, "afterTags=[]", `beforeTags=["x"]`, "beforeTags=[]", "cleared=true", `packageIdentity="x"`}; !slices.Equal(accepted, want) {
		t.Errorf("package category rule also accepts %v, want %v", accepted, want)
	}
	people := queryAuditStrings(ctx, t, h, `SELECT DISTINCT concat_ws(' ',device,subject,(actor IS NULL)::text) FROM audit_verdict WHERE event_type=$1 AND new='{}'`, taxonomy)
	if !slices.Equal(people, []string{"false"}) {
		t.Errorf("package category rule accepts a device, a subject or no person: %v", people)
	}
	for tags, refused := range map[string]bool{
		`["build-tools","web"]`:               false,
		`["` + strings.Repeat("a", 64) + `"]`: false,
		`["` + strings.Repeat("a", 65) + `"]`: true,
		`["Web"]`:                             true,
		`["web-"]`:                            true,
		`["web",1]`:                           true,
		`["web",null]`:                        true,
		`["web",["web"]]`:                     true,
		"[" + strings.Repeat(`"a",`, 255) + `"a"]`: false,
		"[" + strings.Repeat(`"a",`, 256) + `"a"]`: true,
	} {
		for _, key := range []string{"beforeTags", "afterTags"} {
			got := queryAuditStrings(ctx, t, h, `SELECT unnest(audit_verdict_new(event_type,actor,device,subject,data||jsonb_build_object($2::text,$3::jsonb)))
 FROM audit_valid_row WHERE event_type=$1`, taxonomy, key, tags)
			if refused != slices.Contains(got, "audit_events_package_taxonomy_override_check") || !refused && len(got) != 0 {
				t.Errorf("%s = %.40s is refused by %v, want refused = %t", key, tags, got, refused)
			}
		}
	}
}
