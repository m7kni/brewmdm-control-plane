package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
)

func sameDocumentPayload(raw []byte, expected string) bool {
	var a, b map[string]any
	return json.Unmarshal(raw, &a) == nil && json.Unmarshal([]byte(expected), &b) == nil && reflect.DeepEqual(a, b)
}

// Reopening must read the selected persisted revision, not the save response
// or a caller-supplied document. Native Owner authority is checked on each read.
func TestProductivityDocumentReopensPersistedCurrentRevision(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, false)
	s := newOperatorFixtureService(f)
	ctx := context.Background()
	request := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.screensharing.host.settings", Identifier: "com.example.screen-host", Payload: []byte(`{"MaximumVirtualDisplays":1}`), EnrolmentIDs: []string{f.enrolmentA.String()}}
	saved, err := s.Save(ctx, f.session, request, "privacy-document-save-one")
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(saved.Body, &receipt); err != nil {
		t.Fatal(err)
	}
	first, err := s.ReadProductivityDocument(ctx, f.session, receipt.DeclarationID)
	if err != nil || !sameDocumentPayload(first.Payload, `{"MaximumVirtualDisplays":1}`) {
		t.Fatalf("reopen first: %v %+v", err, first)
	}
	request.DeclarationID = receipt.DeclarationID
	request.Payload = []byte(`{"MaximumVirtualDisplays":2}`)
	if _, err := s.Save(ctx, f.session, request, "privacy-document-save-two"); err != nil {
		t.Fatal(err)
	}
	// A new service instance cannot retain the first save's component/session state.
	second, err := newOperatorFixtureService(f).ReadProductivityDocument(ctx, f.session, receipt.DeclarationID)
	if err != nil || !sameDocumentPayload(second.Payload, `{"MaximumVirtualDisplays":2}`) || second.RevisionID == first.RevisionID {
		t.Fatalf("reopen current: %v %+v", err, second)
	}
	before := operatorEffects(t, f)
	for _, change := range []struct{ name, query string }{
		{"operations-capable operator", `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT user_id FROM sessions WHERE id=$1)`},
		{"session without an identity", `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`},
	} {
		t.Run(change.name, func(t *testing.T) {
			if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='owner'`); err != nil {
				t.Fatal(err)
			}
			if _, err := f.harness.AdminPool().Exec(ctx, change.query, f.session.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ReadProductivityDocument(ctx, f.session, receipt.DeclarationID); !errors.Is(err, ErrOperatorForbidden) {
				t.Fatalf("read authority=%v", err)
			}
		})
	}
	requireOperatorEffectsUnchanged(t, f, before)
}

func TestProductivityDocumentReopensCompactPayloadAfterJSONBExpansion(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, false)
	ctx := context.Background()
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0'`); err != nil {
		t.Fatal(err)
	}
	const compactLimit = 32 << 10
	payload := append([]byte(`{"ShouldDoManagedMigration":false,"ShouldMigrateSecurityPrivacySettings":false,"ExcludedPaths":[`), bytes.Repeat([]byte(`"/",`), compactLimit/4-64)...)
	payload = append(payload[:len(payload)-1], []byte(`]}`)...)
	if len(payload) > compactLimit {
		t.Fatal("fixture exceeds existing compact authoring limit")
	}
	saved, err := newOperatorFixtureService(f).Save(ctx, f.session, OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.migration-assistant.settings", Identifier: "com.example.compact-migration", Payload: payload, EnrolmentIDs: []string{f.enrolmentA.String()}}, "privacy-compact-document")
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		DeclarationID string `json:"declarationId"`
	}
	if json.Unmarshal(saved.Body, &receipt) != nil {
		t.Fatal("receipt")
	}
	document, err := newOperatorFixtureService(f).ReadProductivityDocument(ctx, f.session, receipt.DeclarationID)
	if err != nil || !sameDocumentPayload(document.Payload, string(payload)) {
		t.Fatalf("compact admitted document cannot reopen after JSONB formatting: %v", err)
	}
}

func TestProductivityDocumentRefusesUnadmittedMaterial(t *testing.T) {
	t.Parallel()
	f := newOperatorFixture(t, false)
	s := newOperatorFixtureService(f)
	ctx := context.Background()
	for _, row := range []struct{ class, kind, origin string }{
		{"activation", "com.apple.activation.simple", "operator"},
		{"asset", "com.apple.asset.credential.userpassword", "operator"},
		{"configuration", "com.apple.management.organization-info", "operator"},
		{"configuration", "com.apple.configuration.app.settings", "operator"},
		{"configuration", "com.apple.configuration.management.status-subscriptions", "status_subscription"},
	} {
		id, revision := uuid.New(), uuid.New()
		identifier := "com.example." + id.String()
		if row.origin == "status_subscription" {
			identifier = "com.brewmdm.status-subscriptions." + id.String()
		}
		if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($1,$2,$3,$4,$5)`, id, row.class, row.kind, identifier, row.origin); err != nil {
			t.Fatal(err)
		}
		if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{}')`, revision, id); err != nil {
			t.Fatal(err)
		}
		if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, revision, id); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ReadProductivityDocument(ctx, f.session, id.String()); !errors.Is(err, ErrOperatorConflict) {
			t.Errorf("%s/%s/%s read=%v", row.class, row.kind, row.origin, err)
		}
	}
	id, err := NewPostgresEngine(f.harness.ApplicationPool(), false).Save(ctx, SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.screensharing.host.settings", Identifier: "com.example.cohort-owned-screen", Payload: []byte(`{}`), EnrolmentIDs: []uuid.UUID{f.enrolmentA}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_declaration_assignments SET cohort_workload_id=$1 WHERE declaration_id=$2`, uuid.New(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadProductivityDocument(ctx, f.session, id.String()); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("cohort-owned read=%v", err)
	}
	if _, err := s.ReadProductivityDocument(ctx, f.session, uuid.NewString()); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("unknown read=%v", err)
	}
}
