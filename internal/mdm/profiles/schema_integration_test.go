package profiles

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestProfileSchemaRefusesOperatorLegacyWithoutPartialChanges(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	ctx := context.Background()
	applyPreRoutingProfileSchema(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.legacy','com.example.unowned-legacy')`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	fragment, err := os.ReadFile("../../../db/schema/000000000909_mdm_profile_routing_and_pppc_editor.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, string(fragment)); err == nil || !strings.Contains(err.Error(), "BMC0181_LEGACY_DECLARATION_PREREQUISITE") {
		t.Fatalf("prerequisite refusal=%v", err)
	}
	var changed bool
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name='mdm_declarations' AND column_name='origin') OR EXISTS(SELECT 1 FROM information_schema.tables WHERE table_name='mdm_profile_assignments')`).Scan(&changed); err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("prerequisite refusal partially changed schema")
	}
}

func TestProfileHistoryPrivilegesRemainAppendOnly(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	for _, table := range []string{"mdm_profiles", "mdm_profile_document_revisions", "mdm_profile_intent_receipts", "mdm_profile_manifest_witnesses", "mdm_profile_command_ownership", "mdm_profile_route_audit"} {
		var update, remove bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT has_table_privilege(current_user,$1,'UPDATE'),has_table_privilege(current_user,$1,'DELETE')`, table).Scan(&update, &remove); err != nil {
			t.Fatal(err)
		}
		if update || remove {
			t.Fatalf("%s is not append-only: update=%v delete=%v", table, update, remove)
		}
	}
	for _, column := range []string{"assignment_generation", "selected_route", "profile_declaration_id"} {
		var update bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT has_column_privilege(current_user,'mdm_profile_deliveries',$1,'UPDATE')`, column).Scan(&update); err != nil {
			t.Fatal(err)
		}
		if update {
			t.Fatalf("mdm_profile_deliveries.%s is mutable", column)
		}
	}
}

func TestProfileRouteAuditVocabularyAndAuthorityAreClosed(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "audit-vocabulary-profile")
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"mdm.profile.intent-saved", "mdm.profile.route-selected", "mdm.profile.pppc-saved", "mdm.profile.route-reselected", "mdm.profile.generation-retired", "mdm.profile.declarative-removal"} {
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		actor := uuid.Nil
		if event == "mdm.profile.intent-saved" || event == "mdm.profile.route-selected" || event == "mdm.profile.pppc-saved" {
			actor = mustUUID(session.UserID)
		}
		if err := recordProfileRouteAuditTx(ctx, tx, event, actor, mustUUID(delivery.AssignmentID), 1, RouteImperative); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []struct {
		event string
		actor any
	}{{"mdm.profile.unknown", nil}, {"mdm.profile.intent-saved", nil}, {"mdm.profile.route-reselected", session.UserID}} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_route_audit(id,event_type,actor_user_id,assignment_id,generation,route) VALUES($1,$2,$3,$4,1,'imperative')`, uuid.New(), bad.event, bad.actor, delivery.AssignmentID); err == nil {
			t.Fatalf("invalid audit authority accepted: %s", bad.event)
		}
	}
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_route_audit`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("rolled-back or refused audit facts persisted: %d", count)
	}
}

// applyPreRoutingProfileSchema applies a bounded fixture that stops before the
// routing fragments, for the one proof that applies the routing fragment itself.
func applyPreRoutingProfileSchema(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000150_audit_event_vocabulary.sql", "000000000180_mdm_enrolments.sql", "000000000181_mdm_commands.sql", "000000000182_mdm_credentials.sql", "000000000183_mdm_profiles.sql", "000000000184_mdm_identity.sql", "000000000188_mdm_inventory_facts.sql", "000000000190_mdm_issued_profile_rights.sql", "000000000193_mdm_issued_rights_lifecycle.sql", "000000000194_mdm_profile_removal_audit.sql", "000000000196_mdm_declarations.sql", "000000000197_mdm_declaration_assignments.sql", "000000000198_mdm_declaration_manifests.sql", "000000000903_mdm_declaration_status_facts.sql", "000000000904_mdm_declaration_status_applied_cursor.sql", "000000000910_mdm_enrolment_lifecycle.sql"} {
		content, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build profile schema: %v", err)
	}
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatalf("apply profile schema: %v", err)
	}
	// The connect path records the last connect in a table from a later
	// fragment than this bounded fixture loads; supply just that table.
	if _, err := harness.MigrationPool().Exec(ctx, `CREATE TABLE IF NOT EXISTS mdm_enrolment_connects (enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE, last_connect_at timestamptz NOT NULL); GRANT SELECT, INSERT, UPDATE (last_connect_at) ON mdm_enrolment_connects TO brewmdm_app`); err != nil {
		t.Fatalf("add last-connect table to bounded fixture: %v", err)
	}
}
