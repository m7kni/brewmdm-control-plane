package schema_test

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const curatedPolicyPredecessor = "818be4b3924096984002cdde0063856c917fe1aedbfaa6f3c51cca0b566dc1b4"

func TestCuratedPolicyMigration279(t *testing.T) {
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "279" })
	target := current
	if index >= 0 && index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}

	h := startEmptyParallel(t)
	ctx := t.Context()
	fingerprinttest.Apply(ctx, t, h, target)
	if !t.Run("fresh", func(t *testing.T) {
		actor, item := seedCuratedPolicyItem(t, h)
		verifyCuratedPolicy(t, h, actor, item)
	}) {
		return
	}
	if index < 1 || current.Steps[index-1].ID != "278" || current.Steps[index].FromDigest != curatedPolicyPredecessor || current.Steps[index].ToDigest != target.HexDigest() {
		t.Fatal("missing direct curated policy transition from 278 to 279")
	}
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	t.Run("upgrade278", func(t *testing.T) {
		ctx := t.Context()
		h.Reset(t)
		prior := fingerprinttest.SnapshotSource(t, current, index)
		fingerprinttest.Apply(ctx, t, h, prior)
		actor, item := seedCuratedPolicyItem(t, h)
		before := curatedAuditPredicates(t, h)
		fingerprinttest.Apply(ctx, t, h, target)
		assertMigrationState(ctx, t, h, target, index+1)
		if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
			t.Fatal("fresh and upgraded catalogues differ")
		}
		for name, after := range curatedAuditPredicates(t, h) {
			lines := strings.Split(after, "\n")
			kept := slices.DeleteFunc(lines, func(line string) bool {
				return strings.Contains(line, "'mdm.package-catalogue.curated-policy-changed'::text") &&
					strings.Contains(line, "'mdm.package-catalogue.curated-policy-applied'::text")
			})
			if len(lines)-len(kept) != 1 || strings.Join(kept, "\n") != before[name] {
				t.Errorf("%s did not preserve every predecessor audit clause", name)
			}
		}
		verifyCuratedPolicy(t, h, actor, item)
	})
}

func curatedAuditPredicates(t *testing.T, h *testdb.Harness) map[string]string {
	t.Helper()
	result := make(map[string]string)
	for _, name := range []string{"audit_events_event_type_check", "audit_events_actor_subject_check", "audit_events_check"} {
		var definition string
		if err := h.MigrationPool().QueryRow(t.Context(), `SELECT pg_get_constraintdef(oid) FROM pg_constraint
WHERE conrelid = 'public.audit_events'::regclass AND conname = $1`, name).Scan(&definition); err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		result[name] = definition
	}
	return result
}

func seedCuratedPolicyItem(t *testing.T, h *testdb.Harness) (uuid.UUID, uuid.UUID) {
	t.Helper()
	actor, item := uuid.New(), uuid.New()
	if _, err := h.MigrationPool().Exec(t.Context(), `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO mdm_package_catalogue_items
(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at)
VALUES($1,'Example Tool','com.example.tool.pkg','EXAMPLE001','com.example.tool','CFBundleShortVersionString',$2,clock_timestamp())`, item, actor); err != nil {
		t.Fatalf("seed catalogue item as the app role: %v", err)
	}
	return actor, item
}

func verifyCuratedPolicy(t *testing.T, h *testdb.Harness, actor, item uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	app := h.ApplicationPool()
	const read = `SELECT curated_title_id,curated_policy_change_id::text FROM mdm_package_catalogue_items WHERE id=$1`
	var storedTitle, storedChange *string
	if err := app.QueryRow(ctx, read, item).Scan(&storedTitle, &storedChange); err != nil {
		t.Fatalf("read initial curated advancement policy: %v", err)
	}
	if storedTitle != nil || storedChange != nil {
		t.Fatal("item without an explicit choice must start in manual mode with no policy-change ID")
	}

	var columns []string
	var tableUpdate bool
	if err := app.QueryRow(ctx, `SELECT array_agg(attname::text ORDER BY attname::text) FILTER (
  WHERE has_column_privilege(current_user, attrelid, attnum, 'UPDATE')),
  has_table_privilege(current_user, 'public.mdm_package_catalogue_items', 'UPDATE')
FROM pg_attribute WHERE attrelid='public.mdm_package_catalogue_items'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns, &tableUpdate); err != nil {
		t.Fatal(err)
	}
	want := []string{"active_revision_id", "curated_policy_change_id", "curated_title_id", "delivery_route", "display_name", "patcher_label", "postinstall_script_id", "preinstall_script_id", "retired_at", "uninstall_script_id"}
	if tableUpdate || !slices.Equal(columns, want) {
		t.Fatalf("app role update bounds: table=%t, columns=%v; want columns %v only", tableUpdate, columns, want)
	}
	var grantees []string
	if err := h.MigrationPool().QueryRow(ctx, `SELECT array_agg(pg_get_userbyid(acl.grantee)::text ORDER BY a.attname,acl.grantee)
FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) acl
WHERE a.attrelid='public.mdm_package_catalogue_items'::regclass
  AND a.attname IN ('curated_title_id','curated_policy_change_id') AND acl.privilege_type='UPDATE'`).Scan(&grantees); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(grantees, []string{"brewmdm_app", "brewmdm_app"}) {
		t.Fatalf("curated policy column update grantees = %v; want only the app role on each column", grantees)
	}
	_, err := app.Exec(ctx, `UPDATE mdm_package_catalogue_items SET publisher_team_id='EXAMPLE002' WHERE id=$1`, item)
	requireReaderSetError(t, "update publisher", err, "42501", "", "")

	const itemCheck = "mdm_package_catalogue_items_curated_policy_check"
	update := func(title, change any) error {
		_, err := app.Exec(ctx, `UPDATE mdm_package_catalogue_items SET curated_title_id=$2,curated_policy_change_id=$3 WHERE id=$1`, item, title, change)
		return err
	}
	const title = "example-tool"
	followChange, manualChange := uuid.New(), uuid.New()
	requireReaderSetError(t, "follow without a policy change", update(title, nil), "23514", itemCheck, "")
	requireReaderSetError(t, "zero change ID", update(nil, uuid.Nil), "23514", itemCheck, "")
	for _, invalid := range []string{"", "Example-Tool", "example--tool", "example-tool\n", strings.Repeat("x", 65)} {
		requireReaderSetError(t, "invalid curated title ID", update(invalid, followChange), "23514", itemCheck, "")
	}
	if err := update(title, followChange); err != nil {
		t.Fatalf("set follow-latest: %v", err)
	}
	if err := app.QueryRow(ctx, read, item).Scan(&storedTitle, &storedChange); err != nil || storedTitle == nil || *storedTitle != title || storedChange == nil || *storedChange != followChange.String() {
		t.Fatalf("follow-latest must retain the exact title and change ID: %v", err)
	}
	if err := update(nil, manualChange); err != nil {
		t.Fatalf("return to manual: %v", err)
	}
	if err := app.QueryRow(ctx, read, item).Scan(&storedTitle, &storedChange); err != nil || storedTitle != nil || storedChange == nil || *storedChange != manualChange.String() {
		t.Fatalf("return to manual must clear only the title and retain the new change ID: %v", err)
	}

	verifyCuratedPolicyAudit(t, h, actor, item, title, followChange, manualChange)
}

func verifyCuratedPolicyAudit(t *testing.T, h *testdb.Harness, actor, item uuid.UUID, title string, followChange, manualChange uuid.UUID) {
	t.Helper()
	const changed = "mdm.package-catalogue.curated-policy-changed"
	const applied = "mdm.package-catalogue.curated-policy-applied"
	const auditCheck = "audit_events_mdm_package_catalogue_curated_policy_check"
	insert := func(t *testing.T, event string, user, device, subject any, fields any) error {
		t.Helper()
		_, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO audit_events(event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data)
VALUES($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`, event, user, device, subject, fields)
		return err
	}
	with := func(base map[string]any, key string, value any) map[string]any {
		fields := maps.Clone(base)
		fields[key] = value
		return fields
	}
	const upperUUID = "AAAAAAAA-0000-4000-8000-000000000001"
	for _, attribution := range []string{"browser", "agent"} {
		t.Run(attribution, func(t *testing.T) {
			base := map[string]any{
				"schemaVersion": 1, "itemId": item.String(), "curatedTitleId": title,
				"policy": "follow-latest", "policyChangeId": followChange.String(),
			}
			if attribution == "browser" {
				base["sessionId"] = uuid.NewString()
			} else {
				base["agentCredentialId"], base["agentUseId"] = uuid.NewString(), uuid.NewString()
			}
			manual := with(base, "policy", "manual")
			manual["policyChangeId"] = manualChange.String()
			first := with(base, "revisionId", uuid.NewString())
			first["packageSha256"] = strings.Repeat("a", 64)
			next := with(first, "previousRevisionId", uuid.NewString())
			for _, proof := range []struct {
				event  string
				fields map[string]any
			}{{changed, base}, {changed, manual}, {applied, first}, {applied, next}} {
				if err := insert(t, proof.event, actor, nil, item, proof.fields); err != nil {
					t.Fatalf("insert valid %s: %v", proof.event, err)
				}
				reject := func(label string, fields any) {
					t.Helper()
					requireReaderSetError(t, label, insert(t, proof.event, actor, nil, item, fields), "23514", auditCheck, "")
				}
				reject("array envelope", []string{"schemaVersion"})
				for _, wrong := range []struct {
					key   string
					value any
				}{
					{"extra", true}, {"schemaVersion", "1"}, {"itemId", uuid.NewString()},
					{"curatedTitleId", 123}, {"curatedTitleId", "Example-Tool"}, {"curatedTitleId", nil},
					{"policy", "custom"}, {"policyChangeId", uuid.Nil.String()}, {"policyChangeId", upperUUID},
				} {
					reject(wrong.key, with(proof.fields, wrong.key, wrong.value))
				}
				requireReaderSetError(t, "missing actor", insert(t, proof.event, nil, nil, item, proof.fields), "23514", auditCheck, "")
				requireReaderSetError(t, "zero actor", insert(t, proof.event, uuid.Nil, nil, item, proof.fields), "23514", "", "")
				requireReaderSetError(t, "device actor", insert(t, proof.event, nil, uuid.New(), item, proof.fields), "23514", "audit_events_check2", "")
				requireReaderSetError(t, "missing subject", insert(t, proof.event, actor, nil, nil, proof.fields), "23514", auditCheck, "")
				if attribution == "browser" {
					reject("mixed attribution", with(proof.fields, "agentUseId", uuid.NewString()))
					reject("noncanonical session", with(proof.fields, "sessionId", upperUUID))
				} else {
					reject("mixed attribution", with(proof.fields, "sessionId", uuid.NewString()))
					incomplete := maps.Clone(proof.fields)
					delete(incomplete, "agentUseId")
					reject("credential without usage", incomplete)
					reject("zero agent use", with(proof.fields, "agentUseId", uuid.Nil.String()))
					reject("noncanonical credential", with(proof.fields, "agentCredentialId", upperUUID))
				}
				if proof.event == changed {
					reject("revision in policy change", with(proof.fields, "revisionId", uuid.NewString()))
				} else {
					reject("applied manual policy", with(proof.fields, "policy", "manual"))
					reject("missing revision", with(proof.fields, "revisionId", nil))
					reject("noncanonical revision", with(proof.fields, "revisionId", upperUUID))
					reject("bad digest", with(proof.fields, "packageSha256", strings.Repeat("A", 64)))
					reject("same prior revision", with(proof.fields, "previousRevisionId", proof.fields["revisionId"]))
					reject("zero prior revision", with(proof.fields, "previousRevisionId", uuid.Nil.String()))
				}
			}
		})
	}
	requireReaderSetError(t, "unknown curated policy event", insert(t, "mdm.package-catalogue.curated-policy-unknown", actor, nil, item, map[string]any{}), "23514", "", "")
}
