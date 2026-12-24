package declarative

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestSaveAndAssignRefuseNestedKeyUnsupportedOnTheEnrolmentPlatform(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)

	_, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "configuration", DeclarationType: softwareUpdateSettingsType, Identifier: "com.example.nested.refused",
		Payload: []byte(`{"Deferrals":{"CombinedPeriodInDays":10}}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	})
	if !errors.Is(err, errDeclarationValidation) || !strings.Contains(err.Error(), "Deferrals.CombinedPeriodInDays") {
		t.Fatalf("Save() error = %v, want a refusal naming Deferrals.CombinedPeriodInDays", err)
	}
	var stored int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declarations WHERE identifier='com.example.nested.refused'`).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("refused save stored %d declarations (err %v), want 0", stored, err)
	}

	// A declaration stored before the rule can still be assigned only when valid.
	declarationID := insertUnvalidatedDeclaration(ctx, t, harness, "configuration", softwareUpdateSettingsType, "com.example.nested.stored", []byte(`{"Deferrals":{"CombinedPeriodInDays":10}}`))
	if err := engine.Assign(ctx, declarationID, enrolmentID); !errors.Is(err, errDeclarationValidation) {
		t.Fatalf("Assign() error = %v, want a declaration validation refusal", err)
	}
}

func TestReportNestedKeyRefusalsListsStoredDeclarationsWithoutRewritingThem(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)

	stale := []byte(`{"Notifications":true,"Deferrals":{"CombinedPeriodInDays":10}}`)
	staleID := insertUnvalidatedDeclaration(ctx, t, harness, "configuration", softwareUpdateSettingsType, "com.example.nested.stale", stale)
	validID := insertUnvalidatedDeclaration(ctx, t, harness, "configuration", softwareUpdateSettingsType, "com.example.nested.valid", []byte(`{"Deferrals":{"MajorPeriodInDays":10}}`))
	unassignedID := insertUnvalidatedDeclaration(ctx, t, harness, "configuration", softwareUpdateSettingsType, "com.example.nested.unassigned", stale)
	for _, id := range []uuid.UUID{staleID, validID} {
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), id, enrolmentID); err != nil {
			t.Fatal(err)
		}
	}
	_ = unassignedID
	snapshot := func() string {
		var value string
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT string_agg(r.payload::text||d.identifier, '|' ORDER BY d.identifier) FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id)||(SELECT count(*)::text FROM mdm_declaration_assignments)||(SELECT count(*)::text FROM mdm_declaration_revisions)`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := snapshot()

	result, err := engine.ReportNestedKeyRefusals(ctx)
	if err != nil {
		t.Fatal(err)
	}
	report := result.Refusals
	if len(result.Unreadable) != 0 || len(report) != 1 {
		t.Fatalf("report = %+v, want exactly the assigned stale declaration", report)
	}
	got := report[0]
	if got.DeclarationID != staleID || got.EnrolmentID != enrolmentID || got.Identifier != "com.example.nested.stale" || got.DeclarationType != softwareUpdateSettingsType || got.KeyPath != "Deferrals.CombinedPeriodInDays" {
		t.Fatalf("report entry = %+v", got)
	}
	if after := snapshot(); after != before {
		t.Fatalf("report changed stored state:\nbefore %s\nafter  %s", before, after)
	}
}
